//! Answering calls that arrive on a connection this side opened.
//!
//! ONC RPC is symmetric on the wire: a record is a call or a reply, and
//! nothing stops a server from sending calls down a connection the client
//! made. NFSv4.1 depends on that -- its backchannel carries the server's
//! callbacks over the client's own connection ([RFC 8881] sec. 2.10.3.1),
//! which is the only way a callback can reach a client behind NAT or a
//! firewall. The same arrangement on RDMA is specified as bidirectional RPC
//! in [RFC 8167].
//!
//! A [`CallbackService`] is what answers those calls. Give one to
//! [`RpcClient`](super::RpcClient) or a transport and every call the peer
//! sends is passed to it and its answer sent back. Without one, incoming
//! calls are answered `PROG_UNAVAIL`, which is the truthful reply of an
//! endpoint that serves no program.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881
//! [RFC 8167]: https://www.rfc-editor.org/rfc/rfc8167

use std::io::Cursor;

use onc_xdr::{Pack, Unpack};

use super::{accept_stat_data, accepted_reply, auth_stat, fragment_header, msg_body, opaque_auth, rejected_reply, reply_body, rpc_msg};
use crate::error::RpcError;

/// A call the peer sent.
#[derive(Debug)]
pub struct IncomingCall<'a> {
    /// The call's transaction ID, echoed in the reply.
    pub xid: u32,
    /// The program called.
    pub prog: u32,
    /// The program version called.
    pub vers: u32,
    /// The procedure called.
    pub procedure: u32,
    /// The credential the peer presented.
    pub cred: opaque_auth<'a>,
    /// The procedure's arguments, still encoded.
    pub args: &'a [u8],
}

/// The answer to an [`IncomingCall`] (RFC 5531 sec. 9).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallbackReply {
    /// The call ran: its encoded results.
    Success(Vec<u8>),
    /// This side does not serve that program.
    ProgUnavail,
    /// This side serves the program, but not that version.
    ProgMismatch {
        /// Lowest version served.
        low: u32,
        /// Highest version served.
        high: u32,
    },
    /// The program has no such procedure.
    ProcUnavail,
    /// The arguments did not decode.
    GarbageArgs,
    /// The call could not be run for a reason of this side's own.
    SystemErr,
    /// The call is refused because of its credential.
    AuthError(auth_stat),
}

/// Something that answers calls arriving on a client's connection.
///
/// `call` runs on the task that is reading the connection, between reading
/// the call and writing its reply, so it should do its work and return:
/// while it runs, nothing else on the connection is read.
pub trait CallbackService: Send + Sync {
    /// Answer one call.
    fn call(&self, call: &IncomingCall<'_>) -> CallbackReply;
}

impl<S: CallbackService + ?Sized> CallbackService for std::sync::Arc<S> {
    fn call(&self, call: &IncomingCall<'_>) -> CallbackReply {
        (**self).call(call)
    }
}

/// Whether a complete record is a call. A record too short to say is not.
pub(crate) fn is_call(record: &[u8]) -> bool {
    // xid, then msg_type: CALL is 0 (RFC 5531 sec. 9).
    record.get(4..8) == Some(&[0, 0, 0, 0])
}

/// Answer the call in `record` and return the reply, record-marked and
/// ready to write.
///
/// # Errors
///
/// Returns [`RpcError::UnexpectedCall`] when the record claims to be a call
/// but its header does not decode: there is then no transaction ID to
/// answer, and the stream cannot be trusted further.
pub(crate) fn answer_call(record: &[u8], service: Option<&dyn CallbackService>) -> Result<Vec<u8>, RpcError> {
    let mut cursor = Cursor::new(record);
    let Ok((msg, _)) = rpc_msg::unpack(&mut cursor) else {
        return Err(RpcError::UnexpectedCall);
    };
    let msg_body::CALL(call) = msg.body else {
        return Err(RpcError::UnexpectedCall);
    };
    let args_at = usize::try_from(cursor.position()).unwrap_or(record.len()).min(record.len());
    let args = record.get(args_at..).unwrap_or(&[]);

    if call.rpcvers != super::RPC_VERSION_2 {
        // RFC 5531 sec. 9: a call in another RPC version is denied with
        // the one version this side speaks.
        return encode(msg.xid, &reply_body::MSG_DENIED(rejected_reply::rpc_mismatch(super::RPC_VERSION_2, super::RPC_VERSION_2)), &[]);
    }
    let reply = match service {
        Some(s) => s.call(&IncomingCall { xid: msg.xid, prog: call.prog, vers: call.vers, procedure: call.proc, cred: call.cred.borrow(), args }),
        None => CallbackReply::ProgUnavail,
    };

    let accepted = |data| reply_body::MSG_ACCEPTED(accepted_reply { verf: opaque_auth::default(), reply_data: data });
    match &reply {
        CallbackReply::Success(results) => encode(msg.xid, &accepted(accept_stat_data::SUCCESS), results),
        CallbackReply::ProgUnavail => encode(msg.xid, &accepted(accept_stat_data::PROG_UNAVAIL), &[]),
        CallbackReply::ProgMismatch { low, high } => encode(msg.xid, &accepted(accept_stat_data::PROG_MISMATCH { low: *low, high: *high }), &[]),
        CallbackReply::ProcUnavail => encode(msg.xid, &accepted(accept_stat_data::PROC_UNAVAIL), &[]),
        CallbackReply::GarbageArgs => encode(msg.xid, &accepted(accept_stat_data::GARBAGE_ARGS), &[]),
        CallbackReply::SystemErr => encode(msg.xid, &accepted(accept_stat_data::SYSTEM_ERR), &[]),
        CallbackReply::AuthError(stat) => encode(msg.xid, &reply_body::MSG_DENIED(rejected_reply::auth_error(*stat)), &[]),
    }
}

/// One record: the reply header for `xid`, then `results`.
fn encode(xid: u32, body: &reply_body<'_>, results: &[u8]) -> Result<Vec<u8>, RpcError> {
    // Results that are not a whole number of XDR units cannot be a valid
    // encoding; refuse to put them on the wire.
    if !results.len().is_multiple_of(4) {
        return Err(RpcError::WrongLength);
    }
    let mut msg = Vec::with_capacity(32 + results.len());
    let _ = xid.pack(&mut msg)?;
    // msg_type REPLY (RFC 5531 sec. 9).
    let _ = 1u32.pack(&mut msg)?;
    let _ = body.pack(&mut msg)?;
    msg.extend_from_slice(results);

    let len = u32::try_from(msg.len()).ok().filter(|len| *len <= fragment_header::MASK).ok_or(RpcError::WrongLength)?;
    let mut out = Vec::with_capacity(msg.len() + 4);
    out.extend_from_slice(&fragment_header::new(len, true).into_xdr_buf());
    out.extend_from_slice(&msg);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{RPC_VERSION_2, call_body};

    /// A call record (without record marking) for the given target.
    pub(crate) fn call_record(xid: u32, prog: u32, vers: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
        let msg = rpc_msg { xid, body: msg_body::CALL(call_body { rpcvers: RPC_VERSION_2, prog, vers, proc: procedure, cred: opaque_auth::default(), verf: opaque_auth::default() }) };
        let mut out = Vec::new();
        let _ = msg.pack(&mut out).expect("pack");
        out.extend_from_slice(args);
        out
    }

    struct Echo;

    impl CallbackService for Echo {
        fn call(&self, call: &IncomingCall<'_>) -> CallbackReply {
            match (call.prog, call.vers, call.procedure) {
                (0x4000_0000, 1, 0) => CallbackReply::Success(Vec::new()),
                (0x4000_0000, 1, 1) => CallbackReply::Success(call.args.to_vec()),
                (0x4000_0000, 1, _) => CallbackReply::ProcUnavail,
                (0x4000_0000, _, _) => CallbackReply::ProgMismatch { low: 1, high: 1 },
                _ => CallbackReply::ProgUnavail,
            }
        }
    }

    /// Strip the record mark and return (xid, the words after `msg_type`).
    fn reply_words(reply: &[u8]) -> (u32, Vec<u32>) {
        let mark = u32::from_be_bytes(reply[..4].try_into().expect("mark"));
        assert_eq!(mark & 0x8000_0000, 0x8000_0000, "last fragment");
        assert_eq!((mark & 0x7FFF_FFFF) as usize, reply.len() - 4);
        let words: Vec<u32> = reply[4..].chunks(4).map(|c| u32::from_be_bytes(c.try_into().expect("word"))).collect();
        assert_eq!(words[1], 1, "msg_type REPLY");
        (words[0], words[2..].to_vec())
    }

    #[test]
    fn a_record_is_a_call_by_its_message_type() {
        assert!(is_call(&call_record(9, 1, 1, 0, &[])));
        assert!(!is_call(&[0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0]));
        assert!(!is_call(&[0, 0, 0, 9]));
    }

    #[test]
    fn a_served_call_gets_its_results() {
        let reply = answer_call(&call_record(0x1234, 0x4000_0000, 1, 1, &[0, 0, 0, 7]), Some(&Echo)).expect("answer");
        let (xid, rest) = reply_words(&reply);
        assert_eq!(xid, 0x1234);
        // MSG_ACCEPTED, an AUTH_NONE verifier, SUCCESS, then the results.
        assert_eq!(rest, [0, 0, 0, 0, 7]);
    }

    #[test]
    fn refusals_follow_rfc_5531() {
        let words = |prog, vers, procedure| reply_words(&answer_call(&call_record(1, prog, vers, procedure, &[]), Some(&Echo)).expect("answer")).1;
        assert_eq!(words(7, 1, 0), [0, 0, 0, 1], "PROG_UNAVAIL");
        assert_eq!(words(0x4000_0000, 2, 0), [0, 0, 0, 2, 1, 1], "PROG_MISMATCH with the range");
        assert_eq!(words(0x4000_0000, 1, 9), [0, 0, 0, 3], "PROC_UNAVAIL");
        // No service at all: nothing is served.
        let none = reply_words(&answer_call(&call_record(1, 0x4000_0000, 1, 0, &[]), None).expect("answer")).1;
        assert_eq!(none, [0, 0, 0, 1]);
    }

    #[test]
    fn an_auth_error_is_a_denial() {
        struct Deny;
        impl CallbackService for Deny {
            fn call(&self, _call: &IncomingCall<'_>) -> CallbackReply {
                CallbackReply::AuthError(auth_stat::AUTH_BADCRED)
            }
        }
        let (_, rest) = reply_words(&answer_call(&call_record(1, 1, 1, 0, &[]), Some(&Deny)).expect("answer"));
        // MSG_DENIED, AUTH_ERROR, AUTH_BADCRED.
        assert_eq!(rest, [1, 1, 1]);
    }

    #[test]
    fn another_rpc_version_is_denied_with_ours() {
        let mut record = call_record(5, 1, 1, 0, &[]);
        record[8..12].copy_from_slice(&3u32.to_be_bytes());
        let (xid, rest) = reply_words(&answer_call(&record, Some(&Echo)).expect("answer"));
        assert_eq!(xid, 5);
        // MSG_DENIED, RPC_MISMATCH, low 2, high 2.
        assert_eq!(rest, [1, 0, 2, 2]);
    }

    #[test]
    fn a_call_that_does_not_decode_cannot_be_answered() {
        // xid and msg_type CALL, then nothing.
        assert!(matches!(answer_call(&[0, 0, 0, 1, 0, 0, 0, 0], Some(&Echo)), Err(RpcError::UnexpectedCall)));
    }

    #[test]
    fn results_must_be_whole_xdr_units() {
        struct Ragged;
        impl CallbackService for Ragged {
            fn call(&self, _call: &IncomingCall<'_>) -> CallbackReply {
                CallbackReply::Success(vec![1, 2, 3])
            }
        }
        assert!(matches!(answer_call(&call_record(1, 1, 1, 0, &[]), Some(&Ragged)), Err(RpcError::WrongLength)));
    }
}
