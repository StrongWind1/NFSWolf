//! The client end to end, against a scripted mount daemon.
//!
//! The daemon stands behind the `RpcTransport` seam. It checks every call
//! against the procedure table of the version it was made under: the
//! procedure must exist, and the arguments must be the type the RFC gives
//! it. It answers with a reply generated from the same RFC's XDR.

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::Mutex;

use nfs_mount::wire::{dirpath, mountstat3};
use nfs_mount::{MountClient, MountError, MountVersion};
use onc_rpc_client::RpcTransport;
use onc_rpc_client::rpc::opaque_auth;
use onc_xdr::{Opaque, Pack, Unpack};

use crate::spec::{of, v1, v3};

/// A mount daemon that answers each call with the next scripted reply.
struct Mountd {
    replies: Mutex<VecDeque<Vec<u8>>>,
    calls: Mutex<Vec<String>>,
}

#[derive(Debug)]
struct Fault(String);

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

impl Mountd {
    fn answering(replies: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self { replies: Mutex::new(replies.into_iter().collect()), calls: Mutex::new(Vec::new()) }
    }

    /// The procedures called so far, by the name their RFC gives them.
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Check a call against the procedure table of its version and take the
    /// next scripted reply: `None` once the script has run out. A call the
    /// RFC does not allow fails the test here.
    fn exchange(&self, prog: u32, vers: u32, procedure: u32, args: &impl Pack) -> (String, Option<Vec<u8>>) {
        assert_eq!(prog, 100_005, "not a call to the MOUNT program");
        let spec = of(vers);
        let p = spec.procedures().iter().find(|p| p.number == procedure).unwrap_or_else(|| panic!("MOUNT version {vers} has no procedure {procedure}"));
        let mut request = Vec::new();
        args.pack(&mut request).expect("the arguments encode");
        if p.arg == "void" {
            assert!(request.is_empty(), "{}: arguments sent to a procedure that takes none", p.name);
        } else {
            spec.decode(&p.arg, &request).unwrap_or_else(|e| panic!("{}: the request is not a valid {}: {e}", p.name, p.arg));
        }
        self.calls.lock().unwrap().push(p.name.clone());
        let reply = self.replies.lock().unwrap().pop_front();
        if let (Some(reply), "void") = (&reply, p.res.as_str()) {
            assert!(reply.is_empty(), "{}: the script answers a procedure that returns nothing", p.name);
        }
        (p.name.clone(), reply)
    }

    fn serve<C: Pack, R: Unpack>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault> {
        let (name, reply) = self.exchange(prog, vers, procedure, args);
        let reply = reply.ok_or_else(|| Fault("connection reset".to_owned()))?;
        let (value, used) = R::unpack(&mut Cursor::new(&reply)).map_err(|e| Fault(format!("{name}: reply does not decode: {e}")))?;
        if used == reply.len() { Ok(value) } else { Err(Fault(format!("{name}: the client left {} bytes of the reply undecoded", reply.len() - used))) }
    }
}

impl RpcTransport for Mountd {
    type Error = Fault;

    async fn call<C, R>(&self, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        self.serve(prog, vers, procedure, args)
    }

    async fn call_as<C, R>(&self, _cred: opaque_auth<'static>, prog: u32, vers: u32, procedure: u32, args: &C) -> Result<R, Fault>
    where
        C: Pack + Send + Sync,
        R: Unpack,
    {
        self.serve(prog, vers, procedure, args)
    }
}

fn path() -> dirpath<'static> {
    dirpath(Opaque::borrowed(b"/srv/nfs"))
}

/// MOUNT version 3 hands back the handle and the flavors the export takes
/// (RFC 1813 sec. 5.2.1), which is how a client learns whether AUTH_SYS will
/// do before it tries.
#[tokio::test]
async fn v3_mnt_returns_the_handle_and_the_flavors() {
    let granted = v3().generate("mountres3", &[("mountinfo.fhandle", "hex:0100070001000200"), ("mountinfo.auth_flavors.#", "2"), ("mountinfo.auth_flavors[0]", "=390003"), ("mountinfo.auth_flavors[1]", "=1")]);
    let sys_only = v3().generate("mountres3", &[("mountinfo.auth_flavors.#", "1"), ("mountinfo.auth_flavors[0]", "=1")]);
    let krb_only = v3().generate("mountres3", &[("mountinfo.auth_flavors.#", "1"), ("mountinfo.auth_flavors[0]", "=390005")]);
    let client = MountClient::v3(Mountd::answering([granted.bytes.clone(), sys_only.bytes.clone(), krb_only.bytes.clone()]));
    assert_eq!(client.version(), MountVersion::V3);

    let mounted = client.mnt(path()).await.expect("a granted mount");
    assert_eq!(mounted.bytes, [1, 0, 7, 0, 1, 0, 2, 0]);
    // The server's order is kept: it is its order of preference (RFC 2623 sec. 2.7).
    assert_eq!(mounted.auth_flavors, [390_003, 1]);
    assert!(mounted.accepts_auth_sys() && !mounted.is_auth_sys_only());

    let mounted = client.mnt(path()).await.expect("a granted mount");
    assert!(mounted.accepts_auth_sys() && mounted.is_auth_sys_only());
    let mounted = client.mnt(path()).await.expect("a granted mount");
    assert!(!mounted.accepts_auth_sys() && !mounted.is_auth_sys_only());
    assert_eq!(client.transport().calls(), ["MOUNTPROC3_MNT", "MOUNTPROC3_MNT", "MOUNTPROC3_MNT"]);
}

/// A refusal is a status, and a call with no reply is not one.
#[tokio::test]
async fn a_refused_mount_is_told_from_a_failed_call() {
    let refused = v3().generate("mountres3", &[("fhs_status", "MNT3ERR_ACCES")]);
    let client = MountClient::v3(Mountd::answering([refused.bytes.clone()]));
    let error = client.mnt(path()).await.expect_err("refused");
    assert!(error.is_denial());
    assert_eq!(error.status(), Some(mountstat3::MNT3ERR_ACCES));
    assert_eq!(error.to_string(), "MNT3ERR_ACCES");

    let error = client.mnt(path()).await.expect_err("no reply");
    assert!(matches!(error, MountError::Rpc(_)), "{error:?}");
    assert!(!error.is_denial());
    assert_eq!(error.status(), None);
}

/// MOUNT version 1 returns 32 bytes and no flavors (RFC 1094 sec. A.5.2); a
/// refusal is a UNIX error number, kept even when MOUNT version 3 has no
/// name for it.
#[tokio::test]
async fn v1_mnt_returns_a_fixed_handle_or_an_errno() {
    let granted = v1().generate("fhstatus", &[]);
    let refused = v1().generate("fhstatus", &[("status", "=13")]);
    let read_only = v1().generate("fhstatus", &[("status", "=30")]);
    let client = MountClient::v1(Mountd::answering([granted.bytes.clone(), refused.bytes.clone(), read_only.bytes.clone(), granted.bytes.clone()]));
    assert_eq!(client.version(), MountVersion::V1);

    let mounted = client.mnt(path()).await.expect("a granted mount");
    assert_eq!(mounted.bytes, granted.bytes("directory"));
    assert_eq!(mounted.bytes.len(), 32);
    assert!(mounted.is_auth_sys_only(), "version 1 negotiates nothing, so AUTH_SYS is assumed");

    assert_eq!(client.mnt(path()).await.expect_err("refused").status(), Some(mountstat3::MNT3ERR_ACCES));
    assert_eq!(client.mnt(path()).await.expect_err("refused").status(), Some(mountstat3::Unknown(30)));
    // The version-specific call gives the reply as it came.
    let raw = client.v1_mnt(path()).await.expect("a reply");
    assert_eq!((raw.status, raw.fhandle.to_vec()), (0, granted.bytes("directory")));
    assert_eq!(client.transport().calls(), ["MOUNTPROC_MNT"; 4]);
}

/// The five procedures besides MNT go out under the client's version, at the
/// numbers that version's table gives them.
#[tokio::test]
async fn the_other_procedures_follow_the_clients_version() {
    for (version, list, exports, names) in
        [(MountVersion::V3, "mountlist", "exports", ["MOUNTPROC3_NULL", "MOUNTPROC3_EXPORT", "MOUNTPROC3_DUMP", "MOUNTPROC3_UMNT", "MOUNTPROC3_UMNTALL"]), (MountVersion::V1, "mountlist", "exportlist", ["MOUNTPROC_NULL", "MOUNTPROC_EXPORT", "MOUNTPROC_DUMP", "MOUNTPROC_UMNT", "MOUNTPROC_UMNTALL"])]
    {
        let spec = of(version.version_number());
        let client = MountClient::new(Mountd::answering([Vec::new(), spec.generate(exports, &[]).bytes.clone(), spec.generate(list, &[]).bytes.clone(), Vec::new(), Vec::new()]), version);
        client.null().await.expect("NULL");
        assert_eq!(client.export().await.expect("EXPORT").0.len(), 2);
        assert_eq!(client.dump().await.expect("DUMP").0.len(), 2);
        client.umnt(path()).await.expect("UMNT");
        client.umntall().await.expect("UMNTALL");
        assert_eq!(client.transport().calls(), names);
    }
}
