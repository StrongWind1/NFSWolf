//! Authentication credentials -- [RFC 5531] sec. 8.2, 14; [RFC 2695].
//!
//! AUTH_SYS (historically AUTH_UNIX) is the flavor essentially every NFS
//! deployment uses, and it authenticates nothing. The credential is a plain
//! struct asserting a UID, GID, and supplementary group list. There is no
//! signature, no shared secret, and no challenge -- the server takes the
//! client's word for who it is, and the only thing standing between an
//! attacker and any file is whether the server bothers to check the source
//! port or the export's host list.
//!
//! AUTH_DH (Diffie-Hellman, also called AUTH_DES) is a deprecated flavor
//! defined in [RFC 2695] and referenced in [RFC 5531] sec. 8.2.  This module
//! provides the wire encoding for its credential and verifier structures.
//! The DES encryption and DH key exchange live in the `auth_dh` module,
//! behind the `auth-dh` Cargo feature, so a default build pulls in no
//! cryptographic dependency for a protocol nobody deploys.
//!
//! [RFC 5531]: https://www.rfc-editor.org/rfc/rfc5531
//! [RFC 2695]: https://www.rfc-editor.org/rfc/rfc2695

use onc_xdr::{Opaque, Pack, Unpack};

use crate::rpc::{auth_flavor, auth_unix, opaque_auth};

/// Maximum supplementary GIDs an AUTH_SYS credential may carry.
///
/// RFC 5531 Appendix A caps the list at 16. Linux knfsd rejects a longer
/// list with `AUTH_BADCRED`, so the encoder truncates rather than sending a
/// credential the server will refuse.
pub const MAX_AUX_GIDS: usize = 16;

/// Authentication flavor identifiers -- [RFC 5531] sec. 8.2.
///
/// [RFC 5531]: https://www.rfc-editor.org/rfc/rfc5531
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u32)]
pub enum AuthFlavor {
    /// `AUTH_NONE` -- no credential at all.
    None = 0,
    /// `AUTH_SYS` / `AUTH_UNIX` -- client-asserted UID and GID, unverified.
    Sys = 1,
    /// `AUTH_SHORT` -- an opaque server-issued handle standing in for AUTH_SYS.
    Short = 2,
    /// `AUTH_DH` -- Diffie-Hellman, effectively extinct.
    Dh = 3,
    /// `RPCSEC_GSS` -- the only flavor that actually authenticates (Kerberos).
    Gss = 6,
    /// `AUTH_TLS` -- RFC 9289 STARTTLS probe for RPC-with-TLS.
    Tls = 7,
    /// A flavor number this crate does not recognise, including vendor-specific
    /// GSS pseudo-flavors.
    Unknown = 255,
}

impl AuthFlavor {
    /// Classify a flavor number from the wire.
    ///
    /// The RPCSEC_GSS pseudo-flavors map to [`AuthFlavor::Gss`], since for any
    /// security question the answer that matters is "this export wants
    /// Kerberos": AUTH_SPNEGO (390000, RFC 5531 Appendix C) and the Kerberos
    /// pseudo-flavors krb5, krb5i and krb5p (390003-390005, RFC 2623
    /// sec. 4.2). The rest of the 390000-390255 pseudo-flavor block is
    /// unassigned and classifies as [`AuthFlavor::Unknown`].
    #[must_use]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Sys,
            2 => Self::Short,
            3 => Self::Dh,
            6 | 390_000 | 390_003..=390_005 => Self::Gss,
            7 => Self::Tls,
            _ => Self::Unknown,
        }
    }

    /// Whether this flavor actually verifies the client's claimed identity.
    ///
    /// True only for `RPCSEC_GSS`. Everything else is an assertion the server
    /// is trusting on faith.
    #[must_use]
    pub const fn is_authenticated(self) -> bool {
        matches!(self, Self::Gss)
    }
}

/// An AUTH_SYS credential.
///
/// Every field is chosen by the client and none is verified, which is the
/// entire basis for UID spraying and identity escalation against an NFS export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSys {
    /// Client hostname.
    ///
    /// Advisory: Linux knfsd logs it and does not use it for access control,
    /// so it does not bypass a hostname-restricted export.
    pub machinename: String,
    /// Effective UID the server will use for permission checks.
    pub uid: u32,
    /// Effective GID -- primary group for permission checks.
    pub gid: u32,
    /// Supplementary GIDs, truncated to [`MAX_AUX_GIDS`] when encoded.
    pub gids: Vec<u32>,
}

impl AuthSys {
    /// Create a credential for `uid`/`gid`, with `gid` as the only group.
    #[must_use]
    pub fn new(uid: u32, gid: u32, hostname: &str) -> Self {
        Self { machinename: hostname.to_owned(), uid, gid, gids: vec![gid] }
    }

    /// Create a root credential (uid 0, gid 0).
    ///
    /// Whether the server honours this depends on its squash configuration; an
    /// export with `no_root_squash` will.
    #[must_use]
    pub fn root(hostname: &str) -> Self {
        Self::new(0, 0, hostname)
    }

    /// Create a credential with supplementary groups.
    ///
    /// `gid` is included in the group list whether or not `gids` already
    /// contains it. A server checking group ownership reads the list rather
    /// than the `gid` field, so a credential whose list omits its own primary
    /// group silently loses group access -- and callers passing an empty slice
    /// to mean "just my primary group" would get no groups at all. Two call
    /// sites in this workspace had grown their own prepend to work around
    /// that; the invariant belongs here instead.
    ///
    /// The list is truncated to [`MAX_AUX_GIDS`] (RFC 5531 Appendix A).
    #[must_use]
    pub fn with_groups(uid: u32, gid: u32, gids: &[u32], hostname: &str) -> Self {
        let mut list = Vec::with_capacity(gids.len() + 1);
        list.push(gid);
        list.extend(gids.iter().copied().filter(|g| *g != gid));
        list.truncate(MAX_AUX_GIDS);
        Self { machinename: hostname.to_owned(), uid, gid, gids: list }
    }

    /// Encode as an [`opaque_auth`] carrying the given stamp.
    ///
    /// The stamp is an arbitrary caller-chosen value (RFC 1057 sec. 9.2).
    /// Linux knfsd leaves the whole credential, stamp included, out of its
    /// duplicate-request cache key; distinct XIDs are what keep two calls
    /// apart there. This function takes the stamp rather than generating one
    /// so that policy stays with the caller and encoding stays deterministic
    /// for tests.
    #[must_use]
    pub fn to_opaque_auth(&self, stamp: u32) -> opaque_auth<'static> {
        let gids = self.gids.get(..MAX_AUX_GIDS).unwrap_or(&self.gids);
        let auth = auth_unix { stamp, machinename: Opaque::owned(self.machinename.as_bytes().to_vec()), uid: self.uid, gid: self.gid, gids: gids.to_vec() };
        opaque_auth::auth_unix(&auth)
    }
}

// --- AUTH_SHORT (RFC 1057 sec 9.2) ---

/// Build an AUTH_SHORT credential from a server-issued opaque token.
///
/// The server issues the token in the reply verifier after a successful
/// AUTH_SYS call. The client replays it verbatim as the credential on
/// subsequent calls, avoiding the overhead of re-sending the full
/// UID/GID/groups structure on every RPC. The token is a bearer credential
/// -- anyone who possesses the bytes can impersonate the session.
#[must_use]
pub fn short_credential(token: &[u8]) -> opaque_auth<'static> {
    opaque_auth { flavor: auth_flavor::AUTH_SHORT, body: Opaque::owned(token.to_vec()) }
}

// --- AUTH_DH (RFC 2695 sec 2.4, RFC 5531 sec 8.2) ---

/// AUTH_DH credential body (RFC 2695 sec 2.4).
///
/// The credential and verifier are separate `opaque_auth` fields in
/// the RPC message.  Use [`to_opaque_auth`](Self::to_opaque_auth) for
/// the credential and [`AuthDesVerf::to_opaque_auth`] for the verifier.
///
/// This type is the wire encoding only.  DES encryption and DH key
/// exchange are in the `auth_dh` module behind the `auth-dh` feature
/// (RFC 5531 sec. 14 declares AUTH_DH deprecated).
#[derive(Debug, Clone)]
pub enum AuthDesCred {
    /// First call: full network name + encrypted key + window (RFC 2695 sec 2.4.1).
    Fullname {
        /// Client's network name (e.g., "unix.1000@domain").
        name: String,
        /// Encrypted conversation key (8 bytes, DES-ECB encrypted with the common key).
        encrypted_key: [u8; 8],
        /// Encrypted window, the credential lifetime (W1 in RFC 2695 sec 2.4.1).
        window: u32,
    },
    /// Subsequent calls: server-assigned nickname (RFC 2695 sec 2.4.2).
    Nickname {
        /// Opaque nickname assigned by the server.
        nickname: u32,
    },
}

impl AuthDesCred {
    /// Encode as the credential [`opaque_auth`] with flavor AUTH_DES (3).
    ///
    /// # Panics
    ///
    /// Only if the full network name is longer than `u32::MAX` bytes, which
    /// an XDR string cannot encode. Writing into the `Vec` cannot fail.
    #[must_use]
    #[expect(clippy::expect_used, reason = "Vec::Write is infallible")]
    pub fn to_opaque_auth(&self) -> opaque_auth<'static> {
        let mut body = Vec::with_capacity(32);
        let _ = self.pack(&mut body).expect("failed to pack AuthDesCred");
        opaque_auth { flavor: auth_flavor::AUTH_DES, body: Opaque::owned(body) }
    }
}

impl Pack for AuthDesCred {
    fn packed_size(&self) -> usize {
        match self {
            // discriminant(4) + name string (4+padded) + encrypted_key(8) + window(4)
            Self::Fullname { name, .. } => 4 + onc_xdr::string_packed_size(name) + 8 + 4,
            // discriminant(4) + nickname(4)
            Self::Nickname { .. } => 4 + 4,
        }
    }

    fn pack(&self, out: &mut impl std::io::Write) -> onc_xdr::Result<usize> {
        match self {
            Self::Fullname { name, encrypted_key, window } => {
                let mut n = 0u32.pack(out)?; // ADN_FULLNAME = 0
                n += onc_xdr::pack_string(name, out)?;
                out.write_all(encrypted_key).map_err(onc_xdr::Error::Io)?;
                n += 8;
                n += window.pack(out)?;
                Ok(n)
            },
            Self::Nickname { nickname } => {
                let mut n = 1u32.pack(out)?; // ADN_NICKNAME = 1
                n += nickname.pack(out)?;
                Ok(n)
            },
        }
    }
}

impl Unpack for AuthDesCred {
    fn unpack(input: &mut impl std::io::Read) -> onc_xdr::Result<(Self, usize)> {
        let mut n = 0;
        let (disc, b) = u32::unpack(input)?;
        n += b;
        match disc {
            0 => {
                let (name, b) = onc_xdr::unpack_string(input)?;
                n += b;
                let (encrypted_key, b) = <[u8; 8]>::unpack(input)?;
                n += b;
                let (window, b) = u32::unpack(input)?;
                n += b;
                Ok((Self::Fullname { name, encrypted_key, window }, n))
            },
            1 => {
                let (nickname, b) = u32::unpack(input)?;
                n += b;
                Ok((Self::Nickname { nickname }, n))
            },
            _ => Err(onc_xdr::Error::InvalidEnumValue(disc)),
        }
    }
}

/// AUTH_DH verifier body (RFC 2695 sec 2.4).
///
/// Carried in the verifier `opaque_auth` field, separate from the
/// credential.  The client verifier carries the encrypted timestamp
/// (DES-CBC with a fullname credential, DES-ECB with a nickname); the
/// server verifier carries the encrypted timestamp minus one second and a
/// nickname.
#[derive(Debug, Clone, Copy)]
pub enum AuthDesVerf {
    /// Client verifier: encrypted timestamp + window verifier.
    Client {
        /// Encrypted timestamp (8 bytes: seconds + useconds).
        encrypted_timestamp: [u8; 8],
        /// Encrypted `window - 1` (4 bytes, XDR-padded to 4); zero with a
        /// nickname credential (RFC 2695 sec 2.4.2).
        encrypted_window_verifier: [u8; 4],
    },
    /// Server verifier: DES-ECB encrypted `timestamp - 1` + nickname
    /// (RFC 2695 sec 2.4.3).
    Server {
        /// DES-ECB encrypted (timestamp.seconds - 1) (8 bytes).
        encrypted_timestamp_minus_one: [u8; 8],
        /// Server-assigned nickname for subsequent calls.
        nickname: u32,
    },
}

impl AuthDesVerf {
    /// Encode as the verifier [`opaque_auth`] with flavor AUTH_DES (3).
    ///
    /// # Panics
    ///
    /// Never in practice: every field has a fixed size and writing into the
    /// `Vec` cannot fail. The `expect` only discharges the `Result` that
    /// `Pack` returns for every type.
    #[must_use]
    #[expect(clippy::expect_used, reason = "Vec::Write is infallible")]
    pub fn to_opaque_auth(self) -> opaque_auth<'static> {
        let mut body = Vec::with_capacity(12);
        let _ = self.pack(&mut body).expect("failed to pack AuthDesVerf");
        opaque_auth { flavor: auth_flavor::AUTH_DES, body: Opaque::owned(body) }
    }
}

impl Pack for AuthDesVerf {
    fn packed_size(&self) -> usize {
        12
    }

    fn pack(&self, out: &mut impl std::io::Write) -> onc_xdr::Result<usize> {
        match self {
            Self::Client { encrypted_timestamp, encrypted_window_verifier } => {
                out.write_all(encrypted_timestamp).map_err(onc_xdr::Error::Io)?;
                out.write_all(encrypted_window_verifier).map_err(onc_xdr::Error::Io)?;
                Ok(12)
            },
            Self::Server { encrypted_timestamp_minus_one, nickname } => {
                out.write_all(encrypted_timestamp_minus_one).map_err(onc_xdr::Error::Io)?;
                let n = 8 + nickname.pack(out)?;
                Ok(n)
            },
        }
    }
}

impl Unpack for AuthDesVerf {
    fn unpack(input: &mut impl std::io::Read) -> onc_xdr::Result<(Self, usize)> {
        let mut n = 0;
        let (first_8, b) = <[u8; 8]>::unpack(input)?;
        n += b;
        let (last_4, b) = <[u8; 4]>::unpack(input)?;
        n += b;
        Ok((Self::Client { encrypted_timestamp: first_8, encrypted_window_verifier: last_4 }, n))
    }
}

impl AuthDesVerf {
    /// Decode as a server verifier (nickname is in the last 4 bytes).
    #[must_use]
    pub fn as_server(self) -> Self {
        match self {
            Self::Client { encrypted_timestamp, encrypted_window_verifier } => Self::Server { encrypted_timestamp_minus_one: encrypted_timestamp, nickname: u32::from_be_bytes(encrypted_window_verifier) },
            s @ Self::Server { .. } => s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kerberos_pseudo_flavors_classify_as_gss() {
        for v in [6_u32, 390_003, 390_004, 390_005] {
            assert_eq!(AuthFlavor::from_u32(v), AuthFlavor::Gss, "flavor {v}");
            assert!(AuthFlavor::from_u32(v).is_authenticated());
        }
    }

    #[test]
    fn auth_sys_is_not_authenticated() {
        assert!(!AuthFlavor::Sys.is_authenticated());
        assert!(!AuthFlavor::None.is_authenticated());
    }

    #[test]
    fn with_groups_truncates_to_the_rfc_limit() {
        let many: Vec<u32> = (100..140).collect();
        let cred = AuthSys::with_groups(1000, 1000, &many, "host");
        assert_eq!(cred.gids.len(), MAX_AUX_GIDS);
    }

    #[test]
    fn root_has_uid_and_gid_zero() {
        let cred = AuthSys::root("host");
        assert_eq!(cred.uid, 0);
        assert_eq!(cred.gid, 0);
    }

    #[test]
    fn new_includes_the_primary_gid_in_the_group_list() {
        // A server checking group ownership reads the gids list, not just gid,
        // so omitting the primary group would silently lose group access.
        let cred = AuthSys::new(1000, 500, "host");
        assert!(cred.gids.contains(&500), "primary gid missing from gids: {:?}", cred.gids);
    }

    #[test]
    fn with_groups_preserves_the_supplied_list() {
        let cred = AuthSys::with_groups(1000, 100, &[100, 42, 27], "host");
        assert_eq!(cred.gids, vec![100, 42, 27], "primary gid first, no duplicate");
    }

    #[test]
    fn with_groups_always_includes_the_primary_gid() {
        // An empty slice must not produce an empty group list: a server
        // resolving group access from the list would deny access the caller
        // legitimately has.
        let cred = AuthSys::with_groups(1000, 500, &[], "host");
        assert_eq!(cred.gids, vec![500]);

        // And it must appear even when the caller supplied other groups.
        let cred = AuthSys::with_groups(1000, 500, &[42], "host");
        assert!(cred.gids.contains(&500), "primary gid missing: {:?}", cred.gids);
    }

    #[test]
    fn encoded_body_is_non_empty_and_carries_the_identity() {
        use onc_xdr::Pack as _;
        let mut buf = Vec::new();
        let _ = AuthSys::new(1000, 1000, "host").to_opaque_auth(42).pack(&mut buf).expect("pack");
        assert!(!buf.is_empty(), "an empty credential body would authenticate as nobody");
        // uid 1000 == 0x3E8 must appear big-endian in the encoded body.
        assert!(buf.windows(4).any(|w| w == 1000_u32.to_be_bytes()), "uid not found in encoded credential");
    }

    #[test]
    fn encoding_is_deterministic_for_a_given_stamp() {
        use onc_xdr::Pack as _;
        let cred = AuthSys::new(0, 0, "host");
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let _ = cred.to_opaque_auth(42).pack(&mut a).expect("pack");
        let _ = cred.to_opaque_auth(42).pack(&mut b).expect("pack");
        assert_eq!(a, b);
        let mut c = Vec::new();
        let _ = cred.to_opaque_auth(43).pack(&mut c).expect("pack");
        assert_ne!(a, c, "stamp must reach the wire");
    }

    // --- AuthFlavor::from_u32 coverage ---

    /// `AUTH_NULL=0`, `AUTH_SYS=1`, `AUTH_SHORT=2`, `AUTH_DH=3` per RFC 5531 sec 8.2.
    #[test]
    fn auth_flavor_from_u32_covers_all_base_flavors() {
        assert_eq!(AuthFlavor::from_u32(0), AuthFlavor::None);
        assert_eq!(AuthFlavor::from_u32(1), AuthFlavor::Sys);
        assert_eq!(AuthFlavor::from_u32(2), AuthFlavor::Short);
        assert_eq!(AuthFlavor::from_u32(3), AuthFlavor::Dh);
        assert_eq!(AuthFlavor::from_u32(6), AuthFlavor::Gss);
    }

    /// RFC 2623 sec 4.2 defines Kerberos pseudo-flavors 390003-390005
    /// (krb5, krb5i, krb5p). They must all map to Gss.
    #[test]
    fn auth_flavor_kerberos_pseudo_flavors_390003_through_390005() {
        assert_eq!(AuthFlavor::from_u32(390_003), AuthFlavor::Gss);
        assert_eq!(AuthFlavor::from_u32(390_004), AuthFlavor::Gss);
        assert_eq!(AuthFlavor::from_u32(390_005), AuthFlavor::Gss);
    }

    /// RFC 5531 Appendix C assigns 390000 to AUTH_SPNEGO, a GSS pseudo-flavor.
    #[test]
    fn auth_flavor_spnego_390000_is_gss() {
        assert_eq!(AuthFlavor::from_u32(390_000), AuthFlavor::Gss);
    }

    #[test]
    fn auth_flavor_unknown_for_unrecognized_values() {
        for v in [4_u32, 5, 8, 100, 390_002, 390_006, u32::MAX] {
            assert_eq!(AuthFlavor::from_u32(v), AuthFlavor::Unknown, "flavor {v} should be Unknown");
        }
    }

    // --- AuthSys encoding details ---

    /// RFC 1057 sec 9.2: the stamp is the first four bytes of the
    /// `auth_unix` body ("unsigned int stamp").
    #[test]
    fn auth_sys_stamp_is_first_four_bytes_of_body() {
        use onc_xdr::{Pack as _, Unpack as _};
        let cred = AuthSys::new(0, 0, "test");
        let auth = cred.to_opaque_auth(0xDEAD_BEEF);
        // Pack the opaque_auth to get the full wire encoding.
        let mut buf = Vec::new();
        let _ = auth.pack(&mut buf).expect("pack");
        // The opaque_auth is: flavor(4) + body_len(4) + body(...)
        // The body starts at offset 8. The stamp is the first u32 inside.
        let body_start = 8;
        let mut cursor = std::io::Cursor::new(&buf[body_start..]);
        let (stamp, _) = u32::unpack(&mut cursor).expect("unpack stamp");
        assert_eq!(stamp, 0xDEAD_BEEF);
    }

    /// The machinename field from `AuthSys` must appear in the encoded body.
    #[test]
    fn auth_sys_machinename_appears_in_encoded_body() {
        use onc_xdr::Pack as _;
        let cred = AuthSys::new(0, 0, "myhost.example.com");
        let auth = cred.to_opaque_auth(1);
        let mut buf = Vec::new();
        let _ = auth.pack(&mut buf).expect("pack");
        // The machinename is XDR-encoded as a length-prefixed opaque.
        // The string bytes must appear somewhere in the body.
        assert!(buf.windows(b"myhost.example.com".len()).any(|w| w == b"myhost.example.com"), "machinename not found in encoded credential");
    }

    /// RFC 5531 Appendix A: `unsigned int gids<16>`.
    #[test]
    fn max_aux_gids_matches_rfc_5531_appendix_a() {
        assert_eq!(MAX_AUX_GIDS, 16);
    }

    /// Verify that `with_groups` deduplicates the primary GID rather than
    /// double-counting it (which would waste a slot in the 16-entry limit).
    #[test]
    fn with_groups_deduplicates_primary_gid() {
        let cred = AuthSys::with_groups(1000, 42, &[42, 100, 200], "host");
        // 42 should appear exactly once despite being both the primary GID
        // and first in the supplied list.
        assert_eq!(cred.gids.iter().filter(|&&g| g == 42).count(), 1);
        assert_eq!(cred.gids, vec![42, 100, 200]);
    }

    /// Verify the encoded `auth_unix` body round-trips through unpack.
    #[test]
    fn auth_sys_to_opaque_auth_body_round_trips() {
        use crate::rpc::auth_unix;
        use onc_xdr::{Pack as _, Unpack as _};

        let cred = AuthSys::with_groups(1000, 500, &[500, 42, 27], "scanner");
        let auth = cred.to_opaque_auth(77);

        // Extract just the body bytes and unpack as auth_unix.
        let mut full_buf = Vec::new();
        let _ = auth.pack(&mut full_buf).expect("pack");
        // opaque_auth: flavor(4) + body_len(4) + body(N)
        let body_len = u32::from_be_bytes(full_buf[4..8].try_into().unwrap()) as usize;
        let body_bytes = &full_buf[8..8 + body_len];

        let mut cursor = std::io::Cursor::new(body_bytes);
        let (decoded, consumed) = auth_unix::unpack(&mut cursor).expect("unpack auth_unix");
        assert_eq!(consumed, body_len);
        assert_eq!(decoded.stamp, 77);
        assert_eq!(decoded.uid, 1000);
        assert_eq!(decoded.gid, 500);
        assert_eq!(decoded.machinename.as_ref(), b"scanner");
        assert_eq!(decoded.gids, vec![500, 42, 27]);
    }

    // --- AUTH_DH (RFC 2695 sec 2.4) ---

    #[test]
    fn auth_des_cred_fullname_round_trip() {
        use onc_xdr::{Pack as _, Unpack as _};
        let cred = AuthDesCred::Fullname { name: "unix.1000@domain".to_owned(), encrypted_key: [1, 2, 3, 4, 5, 6, 7, 8], window: 300 };
        let mut buf = Vec::new();
        let written = cred.pack(&mut buf).expect("pack");
        assert_eq!(written, cred.packed_size());
        let (decoded, consumed) = AuthDesCred::unpack(&mut buf.as_slice()).expect("unpack");
        assert_eq!(consumed, written);
        match decoded {
            AuthDesCred::Fullname { name, encrypted_key, window } => {
                assert_eq!(name, "unix.1000@domain");
                assert_eq!(encrypted_key, [1, 2, 3, 4, 5, 6, 7, 8]);
                assert_eq!(window, 300);
            },
            AuthDesCred::Nickname { .. } => panic!("expected Fullname"),
        }
    }

    #[test]
    fn auth_des_cred_fullname_is_separate_from_verifier() {
        // RFC 2695 sec 2.4.1: credential body is discriminant(4) + name + key(8) + window(4).
        // The verifier (timestamp + window_verifier) is a separate opaque_auth.
        let cred = AuthDesCred::Fullname { name: "unix.0@host".to_owned(), encrypted_key: [0; 8], window: 60 };
        let auth = cred.to_opaque_auth();
        // disc(4) + string_len(4) + "unix.0@host"(11) + pad(1) + key(8) + window(4) = 32
        assert_eq!(auth.body.as_ref().len(), 32);

        let verf = AuthDesVerf::Client { encrypted_timestamp: [0xAA; 8], encrypted_window_verifier: [0xBB; 4] };
        let verf_auth = verf.to_opaque_auth();
        // 8 + 4 = 12 bytes
        assert_eq!(verf_auth.body.as_ref().len(), 12);
    }

    #[test]
    fn auth_des_cred_nickname_round_trip() {
        use onc_xdr::{Pack as _, Unpack as _};
        let cred = AuthDesCred::Nickname { nickname: 42 };
        let mut buf = Vec::new();
        let written = cred.pack(&mut buf).expect("pack");
        // RFC 2695 sec 2.4.2: discriminant(4) + nickname(4) = 8 bytes
        assert_eq!(written, 8);
        assert_eq!(written, cred.packed_size());
        let (decoded, consumed) = AuthDesCred::unpack(&mut buf.as_slice()).expect("unpack");
        assert_eq!(consumed, written);
        match decoded {
            AuthDesCred::Nickname { nickname } => assert_eq!(nickname, 42),
            AuthDesCred::Fullname { .. } => panic!("expected Nickname"),
        }
    }

    #[test]
    fn auth_des_cred_to_opaque_auth_has_des_flavor() {
        let cred = AuthDesCred::Nickname { nickname: 1 };
        let auth = cred.to_opaque_auth();
        assert_eq!(auth.flavor, auth_flavor::AUTH_DES);
        assert!(!auth.body.as_ref().is_empty(), "{:?}", auth.body.as_ref());
    }

    #[test]
    fn auth_des_verf_client_round_trip() {
        use onc_xdr::{Pack as _, Unpack as _};
        let verf = AuthDesVerf::Client { encrypted_timestamp: [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE], encrypted_window_verifier: [0x11, 0x22, 0x33, 0x44] };
        let mut buf = Vec::new();
        let written = verf.pack(&mut buf).expect("pack");
        assert_eq!(written, 12);
        let (decoded, consumed) = AuthDesVerf::unpack(&mut buf.as_slice()).expect("unpack");
        assert_eq!(consumed, 12);
        match decoded {
            AuthDesVerf::Client { encrypted_timestamp, encrypted_window_verifier } => {
                assert_eq!(encrypted_timestamp, [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE]);
                assert_eq!(encrypted_window_verifier, [0x11, 0x22, 0x33, 0x44]);
            },
            AuthDesVerf::Server { .. } => panic!("expected Client"),
        }
    }

    #[test]
    fn auth_des_verf_server_conversion() {
        let verf = AuthDesVerf::Client { encrypted_timestamp: [1; 8], encrypted_window_verifier: 99u32.to_be_bytes() };
        let server = verf.as_server();
        match server {
            AuthDesVerf::Server { encrypted_timestamp_minus_one, nickname } => {
                assert_eq!(encrypted_timestamp_minus_one, [1; 8]);
                assert_eq!(nickname, 99);
            },
            AuthDesVerf::Client { .. } => panic!("expected Server"),
        }
    }

    #[test]
    fn auth_des_cred_invalid_discriminant_rejected() {
        use onc_xdr::{Pack as _, Unpack as _};
        let mut buf = Vec::new();
        let _ = 99u32.pack(&mut buf).expect("pack");
        buf.extend_from_slice(&[0; 32]);
        let err = AuthDesCred::unpack(&mut buf.as_slice());
        assert!(err.is_err());
    }
}
