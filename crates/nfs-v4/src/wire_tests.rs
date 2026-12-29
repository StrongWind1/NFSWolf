//! Unit tests for the NFSv4.0 wire types in [`super`](crate::wire).
//!
//! The byte-level conformance of every operation is checked against the RFC
//! XDR in `tests/integration/`; these tests cover what that suite does not:
//! hand-computed wire layouts, status classification, and the behaviour of
//! the decoders on malformed input.

#![expect(clippy::pedantic, unused_results, reason = "unit test  --  lints are suppressed per project policy")]

use super::*;
use crate::ops::*;

/// Decode one successful operation's result body.
fn decode_op_result_data(op_code: u32, input: &mut impl Read) -> onc_xdr::Result<(ResOpData, usize)> {
    let mut d = Dec::new(input);
    let data = crate::res::decode_ok(op_code, &mut d)?;
    Ok((data, d.consumed()))
}

/// Decode attribute values given their bitmap, keeping what decodes.
fn decode_fattr4(bitmap_words: &[u32], attrvals: &[u8]) -> Fattr4Decoded {
    Fattr4Decoded::from_fattr(&Fattr4 { bitmap: AttrRequest { words: bitmap_words.to_vec() }, attrvals: attrvals.to_vec() })
}

#[test]
fn nfs4_status_from_u32_maps_known_codes() {
    assert_eq!(Nfs4Status::from_u32(0), Nfs4Status::Ok);
    assert_eq!(Nfs4Status::from_u32(1), Nfs4Status::Perm);
    assert_eq!(Nfs4Status::from_u32(2), Nfs4Status::NoEnt);
    assert_eq!(Nfs4Status::from_u32(5), Nfs4Status::Io);
    assert_eq!(Nfs4Status::from_u32(6), Nfs4Status::Nxio);
    assert_eq!(Nfs4Status::from_u32(13), Nfs4Status::Acces);
    assert_eq!(Nfs4Status::from_u32(17), Nfs4Status::Exist);
    assert_eq!(Nfs4Status::from_u32(18), Nfs4Status::Xdev);
    assert_eq!(Nfs4Status::from_u32(20), Nfs4Status::NotDir);
    assert_eq!(Nfs4Status::from_u32(21), Nfs4Status::IsDir);
    assert_eq!(Nfs4Status::from_u32(22), Nfs4Status::Inval);
    assert_eq!(Nfs4Status::from_u32(27), Nfs4Status::Fbig);
    assert_eq!(Nfs4Status::from_u32(28), Nfs4Status::NoSpc);
    assert_eq!(Nfs4Status::from_u32(30), Nfs4Status::Rofs);
    assert_eq!(Nfs4Status::from_u32(31), Nfs4Status::Mlink);
    assert_eq!(Nfs4Status::from_u32(63), Nfs4Status::NameTooLong);
    assert_eq!(Nfs4Status::from_u32(66), Nfs4Status::NotEmpty);
    assert_eq!(Nfs4Status::from_u32(69), Nfs4Status::Dquot);
    assert_eq!(Nfs4Status::from_u32(70), Nfs4Status::Stale);
    assert_eq!(Nfs4Status::from_u32(10001), Nfs4Status::BadHandle);
    assert_eq!(Nfs4Status::from_u32(10003), Nfs4Status::BadCookie);
    assert_eq!(Nfs4Status::from_u32(10004), Nfs4Status::NotSupp);
    assert_eq!(Nfs4Status::from_u32(10005), Nfs4Status::TooSmall);
    assert_eq!(Nfs4Status::from_u32(10006), Nfs4Status::ServerFault);
    assert_eq!(Nfs4Status::from_u32(10007), Nfs4Status::BadType);
    assert_eq!(Nfs4Status::from_u32(10008), Nfs4Status::Delay);
    assert_eq!(Nfs4Status::from_u32(10009), Nfs4Status::Same);
    assert_eq!(Nfs4Status::from_u32(10010), Nfs4Status::Denied);
    assert_eq!(Nfs4Status::from_u32(10011), Nfs4Status::Expired);
    assert_eq!(Nfs4Status::from_u32(10012), Nfs4Status::Locked);
    assert_eq!(Nfs4Status::from_u32(10013), Nfs4Status::Grace);
    assert_eq!(Nfs4Status::from_u32(10014), Nfs4Status::FhExpired);
    assert_eq!(Nfs4Status::from_u32(10015), Nfs4Status::ShareDenied);
    assert_eq!(Nfs4Status::from_u32(10016), Nfs4Status::WrongSec);
    assert_eq!(Nfs4Status::from_u32(10017), Nfs4Status::ClidInuse);
    assert_eq!(Nfs4Status::from_u32(10018), Nfs4Status::Resource);
    assert_eq!(Nfs4Status::from_u32(10019), Nfs4Status::Moved);
    assert_eq!(Nfs4Status::from_u32(10020), Nfs4Status::NoFilehandle);
    assert_eq!(Nfs4Status::from_u32(10021), Nfs4Status::MinorVersMismatch);
    assert_eq!(Nfs4Status::from_u32(10022), Nfs4Status::StaleClientid);
    assert_eq!(Nfs4Status::from_u32(10023), Nfs4Status::StaleStateid);
    assert_eq!(Nfs4Status::from_u32(10024), Nfs4Status::OldStateid);
    assert_eq!(Nfs4Status::from_u32(10025), Nfs4Status::BadStateid);
    assert_eq!(Nfs4Status::from_u32(10026), Nfs4Status::BadSeqid);
    assert_eq!(Nfs4Status::from_u32(10027), Nfs4Status::NotSame);
    assert_eq!(Nfs4Status::from_u32(10028), Nfs4Status::LockRange);
    assert_eq!(Nfs4Status::from_u32(10029), Nfs4Status::Symlink);
    assert_eq!(Nfs4Status::from_u32(10030), Nfs4Status::RestoreFh);
    assert_eq!(Nfs4Status::from_u32(10031), Nfs4Status::LeaseMoved);
    assert_eq!(Nfs4Status::from_u32(10032), Nfs4Status::AttrNotSupp);
    assert_eq!(Nfs4Status::from_u32(10033), Nfs4Status::NoGrace);
    assert_eq!(Nfs4Status::from_u32(10034), Nfs4Status::ReclaimBad);
    assert_eq!(Nfs4Status::from_u32(10035), Nfs4Status::ReclaimConflict);
    assert_eq!(Nfs4Status::from_u32(10036), Nfs4Status::BadXdr);
    assert_eq!(Nfs4Status::from_u32(10037), Nfs4Status::LocksHeld);
    assert_eq!(Nfs4Status::from_u32(10038), Nfs4Status::Openmode);
    assert_eq!(Nfs4Status::from_u32(10039), Nfs4Status::BadOwner);
    assert_eq!(Nfs4Status::from_u32(10040), Nfs4Status::BadChar);
    assert_eq!(Nfs4Status::from_u32(10041), Nfs4Status::BadName);
    assert_eq!(Nfs4Status::from_u32(10042), Nfs4Status::BadRange);
    assert_eq!(Nfs4Status::from_u32(10043), Nfs4Status::LockNotSupp);
    assert_eq!(Nfs4Status::from_u32(10044), Nfs4Status::OpIllegal);
    assert_eq!(Nfs4Status::from_u32(10045), Nfs4Status::Deadlock);
    assert_eq!(Nfs4Status::from_u32(10046), Nfs4Status::FileOpen);
    assert_eq!(Nfs4Status::from_u32(10047), Nfs4Status::AdminRevoked);
    assert_eq!(Nfs4Status::from_u32(10048), Nfs4Status::CbPathDown);
}

#[test]
fn nfs4_status_unknown_preserves_value() {
    let status = Nfs4Status::from_u32(999);
    assert_eq!(status, Nfs4Status::Unknown(999));
    assert_eq!(status.as_u32(), 999);
}

#[test]
fn attr_request_empty_has_two_zero_words() {
    let ar = AttrRequest::empty();
    assert_eq!(ar.words.len(), 2);
    assert_eq!(ar.words[0], 0);
    assert_eq!(ar.words[1], 0);
}

#[test]
fn attr_request_fsid_only_has_bit_8_set() {
    let ar = AttrRequest::fsid_only();
    assert_eq!(ar.words[0], 1 << 8);
    assert_eq!(ar.words[1], 0);
}

#[test]
fn argop_putpubfh_packed_size_is_4() {
    assert_eq!(ArgOp::Putpubfh.packed_size(), 4);
}

#[test]
fn argop_putpubfh_encodes_opcode_23() {
    let mut buf = Vec::new();
    let n = ArgOp::Putpubfh.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 23, "PUTPUBFH op code must be 23 per RFC 7530 S16.21");
}

#[test]
fn argop_putrootfh_packed_size_is_4() {
    assert_eq!(ArgOp::Putrootfh.packed_size(), 4);
}

#[test]
fn argop_getfh_packed_size_is_4() {
    assert_eq!(ArgOp::Getfh.packed_size(), 4);
}

#[test]
fn argop_lookup_packed_size_includes_string() {
    let op = ArgOp::Lookup(b"test".to_vec());
    // 4 (opcode) + 4 (string len) + 4 (data "test" = 4 bytes, no padding needed)
    assert_eq!(op.packed_size(), 4 + 4 + 4);
}

#[test]
fn compound_args_pack_produces_expected_size() {
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![ArgOp::Putrootfh, ArgOp::Getfh] };
    // tag: 4 (empty XDR string = len 0, padded to 4) + minorversion: 4 + op_count: 4
    // + putrootfh: 4 + getfh: 4 = 20
    let expected = 4 + 4 + 4 + 4 + 4;
    assert_eq!(args.packed_size(), expected);
    let mut buf = Vec::new();
    let n = args.pack(&mut buf).unwrap();
    assert_eq!(n, expected);
    assert_eq!(buf.len(), expected);
}

#[test]
fn compound_args_tag_is_encoded_as_xdr_string() {
    let args = CompoundArgs { tag: "nfswolf".to_owned(), minorversion: 0, ops: vec![] };
    let mut buf = Vec::new();
    _ = args.pack(&mut buf).unwrap();
    // First 4 bytes: string length
    let tag_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(tag_len, 7, "tag 'nfswolf' must be encoded as 7-byte XDR string");
    // Verify the tag bytes follow (with padding to 4-byte boundary)
    let tag_bytes = &buf[4..11];
    assert_eq!(tag_bytes, b"nfswolf");
}

#[test]
fn argop_secinfo_includes_name_string() {
    let op = ArgOp::Secinfo(b"etc".to_vec());
    // 4 (opcode) + 4 (string len) + 4 (data "etc" = 3 bytes + 1 pad)
    assert_eq!(op.packed_size(), 4 + 4 + 4);
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
}

#[test]
fn argop_readdir_includes_cookie_verifier_counts_bitmap() {
    let op = ArgOp::Readdir { cookie: 0, cookieverf: [0; 8], dircount: 4096, maxcount: 65536, attr_request: AttrRequest::empty() };
    // 4 (opcode) + 8 (cookie) + 8 (verifier) + 4 (dircount) + 4 (maxcount) + bitmap(4+8)
    let expected = 4 + 8 + 8 + 4 + 4 + (4 + 2 * 4);
    assert_eq!(op.packed_size(), expected);
}

#[test]
fn argop_read_packed_size_is_32() {
    let op = ArgOp::Read { stateid: Stateid4::from_bytes([0u8; 16]), offset: 0, count: 65536 };
    // 4 (opcode) + 16 (stateid) + 8 (offset) + 4 (count)
    assert_eq!(op.packed_size(), 32);
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 32);
    assert_eq!(buf.len(), 32);
}

#[test]
fn argop_read_encodes_opcode_25() {
    let op = ArgOp::Read { stateid: Stateid4::from_bytes([0u8; 16]), offset: 0, count: 1024 };
    let mut buf = Vec::new();
    _ = op.pack(&mut buf).unwrap();
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 25, "READ op code must be 25 per RFC 7530 S16.23");
}

#[test]
fn argop_putfh_includes_opaque_file_handle() {
    let fh = vec![0xAB; 8]; // 8-byte handle
    let op = ArgOp::Putfh(fh);
    // 4 (opcode) + 4 (opaque length) + 8 (data, no padding needed)
    assert_eq!(op.packed_size(), 4 + 4 + 8);
}

#[test]
fn compound_args_minorversion_is_encoded() {
    let args = CompoundArgs { tag: String::new(), minorversion: 1, ops: vec![] };
    let mut buf = Vec::new();
    _ = args.pack(&mut buf).unwrap();
    // After the tag (4 bytes for empty string), the next 4 bytes are minorversion
    let mv = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(mv, 1, "minorversion=1 must be encoded at offset 4");
}

// --- Status code round-trip tests (RFC 7530 S13) ---

#[test]
fn nfs4_status_all_named_variants_round_trip() {
    // Every named variant must survive from_u32 -> as_u32 -> from_u32 intact.
    let cases: &[(u32, Nfs4Status)] = &[
        (0, Nfs4Status::Ok),
        (1, Nfs4Status::Perm),
        (2, Nfs4Status::NoEnt),
        (5, Nfs4Status::Io),
        (6, Nfs4Status::Nxio),
        (13, Nfs4Status::Acces),
        (17, Nfs4Status::Exist),
        (18, Nfs4Status::Xdev),
        (20, Nfs4Status::NotDir),
        (21, Nfs4Status::IsDir),
        (22, Nfs4Status::Inval),
        (27, Nfs4Status::Fbig),
        (28, Nfs4Status::NoSpc),
        (30, Nfs4Status::Rofs),
        (31, Nfs4Status::Mlink),
        (63, Nfs4Status::NameTooLong),
        (66, Nfs4Status::NotEmpty),
        (69, Nfs4Status::Dquot),
        (70, Nfs4Status::Stale),
        (10001, Nfs4Status::BadHandle),
        (10003, Nfs4Status::BadCookie),
        (10004, Nfs4Status::NotSupp),
        (10005, Nfs4Status::TooSmall),
        (10006, Nfs4Status::ServerFault),
        (10007, Nfs4Status::BadType),
        (10008, Nfs4Status::Delay),
        (10009, Nfs4Status::Same),
        (10010, Nfs4Status::Denied),
        (10011, Nfs4Status::Expired),
        (10012, Nfs4Status::Locked),
        (10013, Nfs4Status::Grace),
        (10014, Nfs4Status::FhExpired),
        (10015, Nfs4Status::ShareDenied),
        (10016, Nfs4Status::WrongSec),
        (10017, Nfs4Status::ClidInuse),
        (10018, Nfs4Status::Resource),
        (10019, Nfs4Status::Moved),
        (10020, Nfs4Status::NoFilehandle),
        (10021, Nfs4Status::MinorVersMismatch),
        (10022, Nfs4Status::StaleClientid),
        (10023, Nfs4Status::StaleStateid),
        (10024, Nfs4Status::OldStateid),
        (10025, Nfs4Status::BadStateid),
        (10026, Nfs4Status::BadSeqid),
        (10027, Nfs4Status::NotSame),
        (10028, Nfs4Status::LockRange),
        (10029, Nfs4Status::Symlink),
        (10030, Nfs4Status::RestoreFh),
        (10031, Nfs4Status::LeaseMoved),
        (10032, Nfs4Status::AttrNotSupp),
        (10033, Nfs4Status::NoGrace),
        (10034, Nfs4Status::ReclaimBad),
        (10035, Nfs4Status::ReclaimConflict),
        (10036, Nfs4Status::BadXdr),
        (10037, Nfs4Status::LocksHeld),
        (10038, Nfs4Status::Openmode),
        (10039, Nfs4Status::BadOwner),
        (10040, Nfs4Status::BadChar),
        (10041, Nfs4Status::BadName),
        (10042, Nfs4Status::BadRange),
        (10043, Nfs4Status::LockNotSupp),
        (10044, Nfs4Status::OpIllegal),
        (10045, Nfs4Status::Deadlock),
        (10046, Nfs4Status::FileOpen),
        (10047, Nfs4Status::AdminRevoked),
        (10048, Nfs4Status::CbPathDown),
        // v4.1 (RFC 8881)
        (10049, Nfs4Status::BadIoMode),
        (10050, Nfs4Status::BadLayout),
        (10051, Nfs4Status::BadSessionDigest),
        (10052, Nfs4Status::BadSession),
        (10053, Nfs4Status::BadSlot),
        (10054, Nfs4Status::CompleteAlready),
        (10055, Nfs4Status::ConnNotBoundToSession),
        (10056, Nfs4Status::DelegAlreadyWanted),
        (10057, Nfs4Status::BackChanBusy),
        (10058, Nfs4Status::LayoutTryLater),
        (10059, Nfs4Status::LayoutUnavailable),
        (10060, Nfs4Status::NoMatchingLayout),
        (10061, Nfs4Status::RecallConflict),
        (10062, Nfs4Status::UnknownLayoutType),
        (10063, Nfs4Status::SeqMisordered),
        (10064, Nfs4Status::SequencePos),
        (10065, Nfs4Status::ReqTooBig),
        (10066, Nfs4Status::RepTooBig),
        (10067, Nfs4Status::RepTooBigToCache),
        (10068, Nfs4Status::RetryUncachedRep),
        (10069, Nfs4Status::UnsafeCompound),
        (10070, Nfs4Status::TooManyOps),
        (10071, Nfs4Status::OpNotInSession),
        (10072, Nfs4Status::HashAlgUnsupp),
        (10074, Nfs4Status::ClientidBusy),
        (10075, Nfs4Status::PnfsIoHole),
        (10076, Nfs4Status::SeqFalseRetry),
        (10077, Nfs4Status::BadHighSlot),
        (10078, Nfs4Status::DeadSession),
        (10079, Nfs4Status::EncrAlgUnsupp),
        (10080, Nfs4Status::PnfsNoLayout),
        (10081, Nfs4Status::NotOnlyOp),
        (10082, Nfs4Status::WrongCred),
        (10083, Nfs4Status::WrongType),
        (10084, Nfs4Status::DirDelegUnavail),
        (10085, Nfs4Status::RejectDeleg),
        (10086, Nfs4Status::ReturnConflict),
        (10087, Nfs4Status::DelegRevoked),
        // v4.2 (RFC 7862)
        (10088, Nfs4Status::PartnerNotSupp),
        (10089, Nfs4Status::PartnerNoAuth),
        (10090, Nfs4Status::UnionNotSupp),
        (10091, Nfs4Status::OffloadDenied),
        (10092, Nfs4Status::WrongLfs),
        (10093, Nfs4Status::BadLabel),
        (10094, Nfs4Status::OffloadNoReqs),
    ];
    for &(raw, expected) in cases {
        let decoded = Nfs4Status::from_u32(raw);
        assert_eq!(decoded, expected, "from_u32({raw}) should yield {expected:?}");
        assert_eq!(decoded.as_u32(), raw, "{expected:?}.as_u32() should yield {raw}");
        // Full round-trip: raw -> variant -> raw -> variant
        assert_eq!(Nfs4Status::from_u32(decoded.as_u32()), expected, "round-trip failed for {raw}");
    }
}

#[test]
fn nfs4_status_unknown_preserves_arbitrary_value() {
    let status = Nfs4Status::from_u32(12345);
    assert_eq!(status, Nfs4Status::Unknown(12345));
    assert_eq!(status.as_u32(), 12345);
}

#[test]
fn nfs4_status_unknown_round_trips_through_as_u32() {
    // The raw value must survive Unknown -> as_u32 -> from_u32 intact.
    let raw = 12345u32;
    let status = Nfs4Status::from_u32(raw);
    assert_eq!(status.as_u32(), raw);
    assert_eq!(Nfs4Status::from_u32(status.as_u32()), Nfs4Status::Unknown(raw));
}

// --- Operation code constants (RFC 7530 S16) ---

#[test]
fn operation_codes_match_rfc7530() {
    // All 37 NFSv4.0 ops (3-39) + ILLEGAL (10044) per RFC 7530 S16.
    assert_eq!(OP_ACCESS, 3, "ACCESS must be 3 (RFC 7530 S16.1)");
    assert_eq!(OP_CLOSE, 4, "CLOSE must be 4 (RFC 7530 S16.2)");
    assert_eq!(OP_COMMIT, 5, "COMMIT must be 5 (RFC 7530 S16.3)");
    assert_eq!(OP_CREATE, 6, "CREATE must be 6 (RFC 7530 S16.4)");
    assert_eq!(OP_DELEGPURGE, 7, "DELEGPURGE must be 7 (RFC 7530 S16.5)");
    assert_eq!(OP_DELEGRETURN, 8, "DELEGRETURN must be 8 (RFC 7530 S16.6)");
    assert_eq!(OP_GETATTR, 9, "GETATTR must be 9 (RFC 7530 S16.7)");
    assert_eq!(OP_GETFH, 10, "GETFH must be 10 (RFC 7530 S16.8)");
    assert_eq!(OP_LINK, 11, "LINK must be 11 (RFC 7530 S16.9)");
    assert_eq!(OP_LOCK, 12, "LOCK must be 12 (RFC 7530 S16.10)");
    assert_eq!(OP_LOCKT, 13, "LOCKT must be 13 (RFC 7530 S16.11)");
    assert_eq!(OP_LOCKU, 14, "LOCKU must be 14 (RFC 7530 S16.12)");
    assert_eq!(OP_LOOKUP, 15, "LOOKUP must be 15 (RFC 7530 S16.13)");
    assert_eq!(OP_LOOKUPP, 16, "LOOKUPP must be 16 (RFC 7530 S16.14)");
    assert_eq!(OP_NVERIFY, 17, "NVERIFY must be 17 (RFC 7530 S16.15)");
    assert_eq!(OP_OPEN, 18, "OPEN must be 18 (RFC 7530 S16.16)");
    assert_eq!(OP_OPENATTR, 19, "OPENATTR must be 19 (RFC 7530 S16.17)");
    assert_eq!(OP_OPEN_CONFIRM, 20, "OPEN_CONFIRM must be 20 (RFC 7530 S16.18)");
    assert_eq!(OP_OPEN_DOWNGRADE, 21, "OPEN_DOWNGRADE must be 21 (RFC 7530 S16.19)");
    assert_eq!(OP_PUTFH, 22, "PUTFH must be 22 (RFC 7530 S16.20)");
    assert_eq!(OP_PUTPUBFH, 23, "PUTPUBFH must be 23 (RFC 7530 S16.21)");
    assert_eq!(OP_PUTROOTFH, 24, "PUTROOTFH must be 24 (RFC 7530 S16.22)");
    assert_eq!(OP_READ, 25, "READ must be 25 (RFC 7530 S16.23)");
    assert_eq!(OP_READDIR, 26, "READDIR must be 26 (RFC 7530 S16.24)");
    assert_eq!(OP_READLINK, 27, "READLINK must be 27 (RFC 7530 S16.25)");
    assert_eq!(OP_REMOVE, 28, "REMOVE must be 28 (RFC 7530 S16.26)");
    assert_eq!(OP_RENAME, 29, "RENAME must be 29 (RFC 7530 S16.27)");
    assert_eq!(OP_RENEW, 30, "RENEW must be 30 (RFC 7530 S16.28)");
    assert_eq!(OP_RESTOREFH, 31, "RESTOREFH must be 31 (RFC 7530 S16.29)");
    assert_eq!(OP_SAVEFH, 32, "SAVEFH must be 32 (RFC 7530 S16.30)");
    assert_eq!(OP_SECINFO, 33, "SECINFO must be 33 (RFC 7530 S16.31)");
    assert_eq!(OP_SETATTR, 34, "SETATTR must be 34 (RFC 7530 S16.32)");
    assert_eq!(OP_SETCLIENTID, 35, "SETCLIENTID must be 35 (RFC 7530 S16.33)");
    assert_eq!(OP_SETCLIENTID_CONFIRM, 36, "SETCLIENTID_CONFIRM must be 36 (RFC 7530 S16.34)");
    assert_eq!(OP_VERIFY, 37, "VERIFY must be 37 (RFC 7530 S16.35)");
    assert_eq!(OP_WRITE, 38, "WRITE must be 38 (RFC 7530 S16.36)");
    assert_eq!(OP_RELEASE_LOCKOWNER, 39, "RELEASE_LOCKOWNER must be 39 (RFC 7530 S16.37)");
    assert_eq!(OP_ILLEGAL, 10044, "ILLEGAL must be 10044 (RFC 7530 S16.38)");
}

#[test]
fn operation_codes_match_rfc8881() {
    assert_eq!(OP_BACKCHANNEL_CTL, 40, "BACKCHANNEL_CTL must be 40 (RFC 8881 S18.33)");
    assert_eq!(OP_BIND_CONN_TO_SESSION, 41, "BIND_CONN_TO_SESSION must be 41 (RFC 8881 S18.34)");
    assert_eq!(OP_EXCHANGE_ID, 42, "EXCHANGE_ID must be 42 (RFC 8881 S18.35)");
    assert_eq!(OP_CREATE_SESSION, 43, "CREATE_SESSION must be 43 (RFC 8881 S18.36)");
    assert_eq!(OP_DESTROY_SESSION, 44, "DESTROY_SESSION must be 44 (RFC 8881 S18.37)");
    assert_eq!(OP_FREE_STATEID, 45, "FREE_STATEID must be 45 (RFC 8881 S18.38)");
    assert_eq!(OP_GET_DIR_DELEGATION, 46, "GET_DIR_DELEGATION must be 46 (RFC 8881 S18.39)");
    assert_eq!(OP_GETDEVICEINFO, 47, "GETDEVICEINFO must be 47 (RFC 8881 S18.40)");
    assert_eq!(OP_GETDEVICELIST, 48, "GETDEVICELIST must be 48 (RFC 8881 S18.41)");
    assert_eq!(OP_LAYOUTCOMMIT, 49, "LAYOUTCOMMIT must be 49 (RFC 8881 S18.42)");
    assert_eq!(OP_LAYOUTGET, 50, "LAYOUTGET must be 50 (RFC 8881 S18.43)");
    assert_eq!(OP_LAYOUTRETURN, 51, "LAYOUTRETURN must be 51 (RFC 8881 S18.44)");
    assert_eq!(OP_SECINFO_NO_NAME, 52, "SECINFO_NO_NAME must be 52 (RFC 8881 S18.45)");
    assert_eq!(OP_SEQUENCE, 53, "SEQUENCE must be 53 (RFC 8881 S18.46)");
    assert_eq!(OP_SET_SSV, 54, "SET_SSV must be 54 (RFC 8881 S18.47)");
    assert_eq!(OP_TEST_STATEID, 55, "TEST_STATEID must be 55 (RFC 8881 S18.48)");
    assert_eq!(OP_WANT_DELEGATION, 56, "WANT_DELEGATION must be 56 (RFC 8881 S18.49)");
    assert_eq!(OP_DESTROY_CLIENTID, 57, "DESTROY_CLIENTID must be 57 (RFC 8881 S18.50)");
    assert_eq!(OP_RECLAIM_COMPLETE, 58, "RECLAIM_COMPLETE must be 58 (RFC 8881 S18.51)");
}

#[test]
fn operation_codes_match_rfc7862() {
    assert_eq!(OP_ALLOCATE, 59, "ALLOCATE must be 59 (RFC 7862 S15.1)");
    assert_eq!(OP_COPY, 60, "COPY must be 60 (RFC 7862 S15.2)");
    assert_eq!(OP_COPY_NOTIFY, 61, "COPY_NOTIFY must be 61 (RFC 7862 S15.3)");
    assert_eq!(OP_DEALLOCATE, 62, "DEALLOCATE must be 62 (RFC 7862 S15.4)");
    assert_eq!(OP_IO_ADVISE, 63, "IO_ADVISE must be 63 (RFC 7862 S15.5)");
    assert_eq!(OP_LAYOUTERROR, 64, "LAYOUTERROR must be 64 (RFC 7862 S15.6)");
    assert_eq!(OP_LAYOUTSTATS, 65, "LAYOUTSTATS must be 65 (RFC 7862 S15.7)");
    assert_eq!(OP_OFFLOAD_CANCEL, 66, "OFFLOAD_CANCEL must be 66 (RFC 7862 S15.8)");
    assert_eq!(OP_OFFLOAD_STATUS, 67, "OFFLOAD_STATUS must be 67 (RFC 7862 S15.9)");
    assert_eq!(OP_READ_PLUS, 68, "READ_PLUS must be 68 (RFC 7862 S15.10)");
    assert_eq!(OP_SEEK, 69, "SEEK must be 69 (RFC 7862 S15.11)");
    assert_eq!(OP_WRITE_SAME, 70, "WRITE_SAME must be 70 (RFC 7862 S15.12)");
    assert_eq!(OP_CLONE, 71, "CLONE must be 71 (RFC 7862 S15.13)");
}

// --- Program/version constants ---

#[test]
fn program_version_constants_match_rfc7530() {
    assert_eq!(NFS4_PROGRAM, 100_003, "NFS program number is 100003 for all NFS versions");
    assert_eq!(NFS4_VERSION, 4, "NFSv4.0 version number is 4");
    assert_eq!(NFS4_PROC_COMPOUND, 1, "COMPOUND is procedure 1 (the only non-NULL procedure)");
}

// --- COMPOUND encoding (RFC 7530 S15.2) ---

#[test]
fn compound_args_empty_ops_packs_correctly() {
    // Empty COMPOUND: tag(XDR string) + minorversion(u32) + argarray_len(u32=0)
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![] };
    let mut buf = Vec::new();
    let n = args.pack(&mut buf).unwrap();
    // Empty tag = 4 bytes (len=0), minorversion = 4 bytes, op count = 4 bytes
    assert_eq!(n, 12);
    assert_eq!(buf.len(), 12);
    // Tag length = 0
    assert_eq!(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]), 0);
    // Minorversion = 0
    assert_eq!(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), 0);
    // Op count = 0
    assert_eq!(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
}

#[test]
fn compound_args_one_putrootfh_packs_correctly() {
    // Single-op COMPOUND with PUTROOTFH.
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![ArgOp::Putrootfh] };
    let mut buf = Vec::new();
    let n = args.pack(&mut buf).unwrap();
    // tag(4) + minorversion(4) + count(4) + putrootfh_opcode(4) = 16
    assert_eq!(n, 16);
    // Op count = 1
    assert_eq!(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 1);
    // Op code = 24 (PUTROOTFH)
    assert_eq!(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]), 24);
}

#[test]
fn compound_args_tag_xdr_string_with_padding() {
    // Tag "abc" is 3 bytes, needs 1 byte padding to reach 4-byte XDR boundary.
    let args = CompoundArgs { tag: "abc".to_owned(), minorversion: 0, ops: vec![] };
    let mut buf = Vec::new();
    let n = args.pack(&mut buf).unwrap();
    // tag: 4 (len) + 4 (3 bytes + 1 pad) = 8; minorversion: 4; count: 4 = 16
    assert_eq!(n, 16);
    // Tag length = 3
    assert_eq!(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]), 3);
    // Tag data
    assert_eq!(&buf[4..7], b"abc");
    // Padding byte must be zero
    assert_eq!(buf[7], 0);
}

#[test]
fn compound_args_minorversion_zero_for_nfsv40() {
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![] };
    let mut buf = Vec::new();
    _ = args.pack(&mut buf).unwrap();
    let mv = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(mv, 0, "NFSv4.0 uses minorversion=0");
}

// --- ArgOp encoding (individual operations) ---

#[test]
fn argop_putrootfh_encodes_opcode_24() {
    let mut buf = Vec::new();
    let n = ArgOp::Putrootfh.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 24, "PUTROOTFH op code must be 24 per RFC 7530 S16.22");
}

#[test]
fn argop_getfh_encodes_opcode_10() {
    let mut buf = Vec::new();
    let n = ArgOp::Getfh.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 10, "GETFH op code must be 10 per RFC 7530 S16.8");
}

#[test]
fn argop_lookup_encodes_opcode_and_name() {
    let op = ArgOp::Lookup(b"etc".to_vec());
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 4 (string len) + 4 (3 bytes "etc" + 1 pad)
    assert_eq!(n, 12);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 15, "LOOKUP op code must be 15 per RFC 7530 S16.13");
    let name_len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(name_len, 3);
    assert_eq!(&buf[8..11], b"etc");
}

#[test]
fn argop_putfh_encodes_opcode_and_handle() {
    let fh = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
    let op = ArgOp::Putfh(fh.clone());
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 4 (opaque len) + 8 (6 bytes + 2 pad)
    assert_eq!(n, 16);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 22, "PUTFH op code must be 22 per RFC 7530 S16.20");
    let fh_len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(fh_len, 6);
    assert_eq!(&buf[8..14], &fh[..]);
}

#[test]
fn argop_putfh_packed_size_accounts_for_padding() {
    // 5-byte handle: 4 (opcode) + 4 (len) + 8 (5 bytes + 3 pad)
    let op = ArgOp::Putfh(vec![0x11; 5]);
    assert_eq!(op.packed_size(), 16);

    // 4-byte handle: 4 (opcode) + 4 (len) + 4 (no padding)
    let op = ArgOp::Putfh(vec![0x22; 4]);
    assert_eq!(op.packed_size(), 12);
}

#[test]
fn argop_read_encodes_stateid_offset_count() {
    let stateid = [0u8; 16]; // anonymous stateid
    let op = ArgOp::Read { stateid: Stateid4::from_bytes(stateid), offset: 0x0000_1000, count: 8192 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 32);
    // opcode at [0..4]
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 25);
    // stateid at [4..20] -- all zeros for anonymous
    assert_eq!(&buf[4..20], &[0u8; 16]);
    // offset at [20..28]
    let offset = u64::from_be_bytes([buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27]]);
    assert_eq!(offset, 0x1000);
    // count at [28..32]
    let count = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
    assert_eq!(count, 8192);
}

#[test]
fn argop_secinfo_encodes_opcode_and_name() {
    let op = ArgOp::Secinfo(b"home".to_vec());
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 4 (string len) + 4 (4 bytes "home", no padding)
    assert_eq!(n, 12);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 33, "SECINFO op code must be 33 per RFC 7530 S16.31");
    let name_len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(name_len, 4);
    assert_eq!(&buf[8..12], b"home");
}

#[test]
fn argop_readdir_encodes_all_fields() {
    let attr_req = AttrRequest::empty();
    let op = ArgOp::Readdir { cookie: 42, cookieverf: 0xDEADu64.to_be_bytes(), dircount: 4096, maxcount: 65536, attr_request: attr_req };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 8 (cookie) + 8 (cookieverf) + 4 (dircount) + 4 (maxcount) + 12 (bitmap: 4 len + 2*4 words)
    let expected = 4 + 8 + 8 + 4 + 4 + 12;
    assert_eq!(n, expected);
    // opcode = 26 (READDIR)
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 26, "READDIR op code must be 26 per RFC 7530 S16.24");
    // cookie at [4..12]
    let cookie = u64::from_be_bytes(buf[4..12].try_into().unwrap());
    assert_eq!(cookie, 42);
    // cookieverf at [12..20]
    let verf = u64::from_be_bytes(buf[12..20].try_into().unwrap());
    assert_eq!(verf, 0xDEAD);
    // dircount at [20..24]
    let dircount = u32::from_be_bytes(buf[20..24].try_into().unwrap());
    assert_eq!(dircount, 4096);
    // maxcount at [24..28]
    let maxcount = u32::from_be_bytes(buf[24..28].try_into().unwrap());
    assert_eq!(maxcount, 65536);
}

#[test]
fn argop_getattr_encodes_opcode_and_bitmap() {
    let op = ArgOp::Getattr(AttrRequest::fsid_only());
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode=9) + 4 (bitmap word count=2) + 4 (word 0: bit 8) + 4 (word 1: 0)
    assert_eq!(n, 16);
    let opcode = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    assert_eq!(opcode, 9, "GETATTR op code must be 9 per RFC 7530 S16.7");
    // Bitmap count = 2
    let bm_count = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(bm_count, 2);
    // Word 0 = 1<<8 = 256 (FATTR4_FSID)
    let w0 = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    assert_eq!(w0, 256);
}

// --- AttrRequest (RFC 7530 S5.6) ---

#[test]
fn attr_request_empty_packed_size() {
    let ar = AttrRequest::empty();
    // 4 (word count) + 4*2 (two zero words) = 12
    assert_eq!(ar.packed_size(), 12);
}

#[test]
fn attr_request_fsid_only_packed_size() {
    let ar = AttrRequest::fsid_only();
    assert_eq!(ar.packed_size(), 12);
}

#[test]
fn attr_request_empty_packs_as_two_zero_words() {
    let ar = AttrRequest::empty();
    let mut buf = Vec::new();
    let n = ar.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
    // Word count = 2
    assert_eq!(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]), 2);
    // Word 0 = 0
    assert_eq!(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), 0);
    // Word 1 = 0
    assert_eq!(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
}

#[test]
fn attr_request_fsid_only_sets_bit_8_in_word_0() {
    let ar = AttrRequest::fsid_only();
    let mut buf = Vec::new();
    _ = ar.pack(&mut buf).unwrap();
    let w0 = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    assert_eq!(w0, 1 << 8, "FATTR4_FSID is attribute 8 -> bit 8 in word 0");
    let w1 = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    assert_eq!(w1, 0, "word 1 should be zero for fsid-only request");
}

#[test]
fn attr_request_round_trips_through_pack_unpack() {
    let ar = AttrRequest::fsid_only();
    let mut buf = Vec::new();
    let packed = ar.pack(&mut buf).unwrap();
    let (decoded, consumed) = AttrRequest::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, packed);
    assert_eq!(decoded.words, ar.words);
}

// --- Anonymous stateid (RFC 7530 S9.1.4.3) ---

#[test]
fn anonymous_stateid_is_all_zeros() {
    // RFC 7530 S9.1.4.3: anonymous stateid has seqid=0 and other=all-zeros.
    // Total 16 bytes: 4 (seqid) + 12 (other).
    let stateid = [0u8; 16];
    let op = ArgOp::Read { stateid: Stateid4::from_bytes(stateid), offset: 0, count: 1024 };
    let mut buf = Vec::new();
    _ = op.pack(&mut buf).unwrap();
    // Stateid bytes at [4..20] must all be zero.
    assert_eq!(&buf[4..20], &[0u8; 16], "anonymous stateid must be 16 zero bytes");
}

// --- CompoundRes unpacking ---

#[test]
fn compound_res_unpacks_empty_response() {
    // Wire: status(0) + tag("", len=0) + result_count(0)
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // status = NFS4_OK
    onc_xdr::pack_string("", &mut wire).unwrap(); // empty tag
    0u32.pack(&mut wire).unwrap(); // zero results
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.status, 0);
    assert_eq!(res.tag, "");
    assert!(res.results.is_empty());
}

#[test]
fn compound_res_unpacks_putrootfh_ok() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // status = NFS4_OK
    onc_xdr::pack_string("", &mut wire).unwrap(); // tag
    1u32.pack(&mut wire).unwrap(); // 1 result
    OP_PUTROOTFH.pack(&mut wire).unwrap(); // op code
    0u32.pack(&mut wire).unwrap(); // op status = OK
    // PUTROOTFH has no result data beyond status.
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results.len(), 1);
    assert_eq!(res.results[0].op_code, OP_PUTROOTFH);
    assert_eq!(res.results[0].status, 0);
    assert!(matches!(res.results[0].data, ResOpData::None));
}

#[test]
fn compound_res_unpacks_getfh_with_handle() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap(); // 1 result
    OP_GETFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // GETFH result: opaque file handle
    let fh = [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45];
    pack_opaque(&fh, &mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results.len(), 1);
    match &res.results[0].data {
        ResOpData::Fh(h) => assert_eq!(h.as_slice(), &fh),
        other => panic!("expected ResOpData::Fh, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_read_with_data_and_eof() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_READ.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // READ result: eof(bool=1) + opaque data
    1u32.pack(&mut wire).unwrap(); // eof = true
    let data = b"hello world";
    pack_opaque(data, &mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Read { eof, data: d } => {
            assert!(*eof);
            assert_eq!(d.as_slice(), b"hello world");
        },
        other => panic!("expected ResOpData::Read, got {other:?}"),
    }
}

#[test]
fn compound_res_stops_at_failed_op() {
    // When an op fails, the server stops and returns no further results.
    let mut wire = Vec::new();
    2u32.pack(&mut wire).unwrap(); // overall status = NFS4ERR_NOENT
    onc_xdr::pack_string("", &mut wire).unwrap();
    2u32.pack(&mut wire).unwrap(); // 2 results in array
    // First op: PUTROOTFH OK
    OP_PUTROOTFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // Second op: LOOKUP fails with NOENT
    OP_LOOKUP.pack(&mut wire).unwrap();
    2u32.pack(&mut wire).unwrap(); // status = NOENT
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.status, 2);
    assert_eq!(res.results.len(), 2);
    assert_eq!(res.results[0].status, 0);
    assert_eq!(res.results[1].status, 2);
    assert_eq!(res.results[1].op_code, OP_LOOKUP);
}

#[test]
fn compound_res_unpacks_secinfo_flavors() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_SECINFO.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // SECINFO result: array of 2 flavors (AUTH_SYS=1, AUTH_NONE=0)
    2u32.pack(&mut wire).unwrap(); // array count
    1u32.pack(&mut wire).unwrap(); // AUTH_SYS
    0u32.pack(&mut wire).unwrap(); // AUTH_NONE
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::SecFlavors(entries) => {
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].flavor, 1);
            assert!(entries[0].gss_oid.is_none());
            assert_eq!(entries[1].flavor, 0);
            assert!(entries[1].gss_oid.is_none());
        },
        other => panic!("expected ResOpData::SecFlavors, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_readdir_entries() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_READDIR.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // READDIR result: cookieverf(8) + entries(linked list) + eof
    wire.extend_from_slice(&[0u8; 8]); // cookieverf
    // Entry 1: value_follows=1, cookie=1, name=".", empty fattr4
    1u32.pack(&mut wire).unwrap(); // value_follows
    1u64.pack(&mut wire).unwrap(); // cookie
    onc_xdr::pack_string(".", &mut wire).unwrap(); // name
    // fattr4: bitmap_count=0, attrvals opaque len=0
    0u32.pack(&mut wire).unwrap(); // bitmap count
    0u32.pack(&mut wire).unwrap(); // attrvals len
    // Entry 2: value_follows=1, cookie=2, name=".."
    1u32.pack(&mut wire).unwrap();
    2u64.pack(&mut wire).unwrap();
    onc_xdr::pack_string("..", &mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // End of list
    0u32.pack(&mut wire).unwrap(); // value_follows=0
    1u32.pack(&mut wire).unwrap(); // eof=true
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Readdir { cookieverf, entries, eof } => {
            assert_eq!(*cookieverf, [0u8; 8]);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].name, b".");
            assert_eq!(entries[0].cookie, 1);
            assert_eq!(entries[1].name, b"..");
            assert_eq!(entries[1].cookie, 2);
            assert!(*eof);
        },
        other => panic!("expected ResOpData::Readdir, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_getattr_fsid() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_GETATTR.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // GETATTR result: bitmap(word_count=2, w0=1<<8, w1=0) + attrvals(fsid4: major + minor)
    2u32.pack(&mut wire).unwrap(); // bitmap count
    (1u32 << 8).pack(&mut wire).unwrap(); // word 0: FATTR4_FSID bit
    0u32.pack(&mut wire).unwrap(); // word 1
    // attrvals opaque: fsid4 = (major=100, minor=200), total 16 bytes
    16u32.pack(&mut wire).unwrap(); // attrvals length
    100u64.pack(&mut wire).unwrap(); // major
    200u64.pack(&mut wire).unwrap(); // minor
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Getattr(attrs) => {
            assert_eq!(attrs.fsid, Some((100, 200)));
            assert!(attrs.sec_label.is_none());
        },
        other => panic!("expected ResOpData::Getattr, got {other:?}"),
    }
}

// --- packed_size consistency ---

#[test]
fn compound_args_packed_size_matches_actual_pack() {
    let compounds = vec![
        CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![] },
        CompoundArgs { tag: "nfswolf".to_owned(), minorversion: 0, ops: vec![ArgOp::Putrootfh, ArgOp::Getfh] },
        CompoundArgs { tag: "x".to_owned(), minorversion: 0, ops: vec![ArgOp::Putrootfh, ArgOp::Lookup(b"etc".to_vec()), ArgOp::Getfh] },
    ];
    for args in &compounds {
        let predicted = args.packed_size();
        let mut buf = Vec::new();
        let actual = args.pack(&mut buf).unwrap();
        assert_eq!(predicted, actual, "packed_size mismatch for compound with tag {:?}", args.tag);
    }
}

// --- Multi-op COMPOUND wire layout ---

#[test]
fn compound_args_multi_op_wire_layout() {
    // PUTROOTFH + LOOKUP("etc") + GETFH  --  verify the full wire sequence.
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![ArgOp::Putrootfh, ArgOp::Lookup(b"etc".to_vec()), ArgOp::Getfh] };
    let mut buf = Vec::new();
    let n = args.pack(&mut buf).unwrap();
    // tag(4) + minorversion(4) + count(4) + putrootfh(4) + lookup(4+4+4=12) + getfh(4) = 32
    assert_eq!(n, 32);
    let mut off = 0;
    // tag length = 0
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 0);
    off += 4;
    // minorversion = 0
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 0);
    off += 4;
    // op count = 3
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 3);
    off += 4;
    // PUTROOTFH opcode = 24
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 24);
    off += 4;
    // LOOKUP opcode = 15
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 15);
    off += 4;
    // LOOKUP name length = 3
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 3);
    off += 4;
    // "etc" + 1 pad byte
    assert_eq!(&buf[off..off + 3], b"etc");
    off += 4; // 3 bytes + 1 pad
    // GETFH opcode = 10
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 10);
}

#[test]
fn compound_res_unpacks_multi_op_response() {
    // Simulate: PUTROOTFH(OK) + LOOKUP(OK) + GETFH(OK, handle=0xBEEF)
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    3u32.pack(&mut wire).unwrap(); // 3 results
    // PUTROOTFH OK
    OP_PUTROOTFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // LOOKUP OK
    OP_LOOKUP.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // GETFH OK + handle
    OP_GETFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    pack_opaque(&[0xBE, 0xEF], &mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results.len(), 3);
    assert_eq!(res.results[0].op_code, OP_PUTROOTFH);
    assert_eq!(res.results[1].op_code, OP_LOOKUP);
    match &res.results[2].data {
        ResOpData::Fh(h) => assert_eq!(h.as_slice(), &[0xBE, 0xEF]),
        other => panic!("expected Fh, got {other:?}"),
    }
}

#[test]
fn compound_res_tag_echoed_back() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("mytag", &mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // zero results
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.tag, "mytag");
}

// =========================================================================
// Golden vector tests -- NFSv4 (RFC 7530)
// =========================================================================

/// Golden vector: CompoundArgs encoding (RFC 7530 S15.2.2).
///
/// PUTROOTFH + LOOKUP("etc") + GETFH, empty tag, minorversion 0.
/// 32 bytes total.
#[test]
fn golden_compound_args_putrootfh_lookup_getfh() {
    #[rustfmt::skip]
    const GOLDEN: [u8; 32] = [
        // tag = "" (empty XDR string: length 0)
        0x00, 0x00, 0x00, 0x00,
        // minorversion = 0
        0x00, 0x00, 0x00, 0x00,
        // op count = 3
        0x00, 0x00, 0x00, 0x03,
        // PUTROOTFH opcode = 24
        0x00, 0x00, 0x00, 0x18,
        // LOOKUP opcode = 15
        0x00, 0x00, 0x00, 0x0F,
        // LOOKUP name length = 3
        0x00, 0x00, 0x00, 0x03,
        // LOOKUP name "etc" + 1 pad byte
        0x65, 0x74, 0x63, 0x00,
        // GETFH opcode = 10
        0x00, 0x00, 0x00, 0x0A,
    ];

    // Pack the struct and verify it matches the golden vector.
    let args = CompoundArgs { tag: String::new(), minorversion: 0, ops: vec![ArgOp::Putrootfh, ArgOp::Lookup(b"etc".to_vec()), ArgOp::Getfh] };
    let mut packed = Vec::new();
    let n = args.pack(&mut packed).unwrap();
    assert_eq!(n, 32);
    assert_eq!(packed, GOLDEN);
}

/// Golden vector: CompoundRes for PUTROOTFH(OK) + GETFH(OK) (RFC 7530).
///
/// status=0, tag="", 2 results. GETFH returns a 4-byte handle [DE AD BE EF].
#[test]
fn golden_compound_res_putrootfh_getfh() {
    #[rustfmt::skip]
    const GOLDEN: [u8; 36] = [
        // overall status = NFS4_OK (0)
        0x00, 0x00, 0x00, 0x00,
        // tag = "" (empty)
        0x00, 0x00, 0x00, 0x00,
        // result count = 2
        0x00, 0x00, 0x00, 0x02,
        // result[0]: PUTROOTFH (24), status OK (0)
        0x00, 0x00, 0x00, 0x18,
        0x00, 0x00, 0x00, 0x00,
        // result[1]: GETFH (10), status OK (0)
        0x00, 0x00, 0x00, 0x0A,
        0x00, 0x00, 0x00, 0x00,
        // GETFH result: opaque handle length = 4
        0x00, 0x00, 0x00, 0x04,
        // handle data [DE AD BE EF]
        0xDE, 0xAD, 0xBE, 0xEF,
    ];

    let (res, consumed) = CompoundRes::unpack(&mut &GOLDEN[..]).unwrap();
    assert_eq!(consumed, GOLDEN.len());
    assert_eq!(res.status, 0);
    assert_eq!(res.tag, "");
    assert_eq!(res.results.len(), 2);

    // First result: PUTROOTFH OK
    assert_eq!(res.results[0].op_code, 24);
    assert_eq!(res.results[0].status, 0);
    assert!(matches!(res.results[0].data, ResOpData::None));

    // Second result: GETFH with handle
    assert_eq!(res.results[1].op_code, 10);
    assert_eq!(res.results[1].status, 0);
    match &res.results[1].data {
        ResOpData::Fh(fh) => assert_eq!(fh.as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF]),
        other => panic!("expected ResOpData::Fh, got {other:?}"),
    }
}

/// Golden vector: CompoundRes with a failed LOOKUP (RFC 7530 S15.2).
///
/// The server stops at the first failing op: PUTROOTFH(OK) + LOOKUP(NOENT).
#[test]
fn golden_compound_res_lookup_failure() {
    #[rustfmt::skip]
    const GOLDEN: [u8; 28] = [
        // overall status = NFS4ERR_NOENT (2)
        0x00, 0x00, 0x00, 0x02,
        // tag = ""
        0x00, 0x00, 0x00, 0x00,
        // result count = 2
        0x00, 0x00, 0x00, 0x02,
        // result[0]: PUTROOTFH (24), status OK (0)
        0x00, 0x00, 0x00, 0x18,
        0x00, 0x00, 0x00, 0x00,
        // result[1]: LOOKUP (15), status NOENT (2)
        0x00, 0x00, 0x00, 0x0F,
        0x00, 0x00, 0x00, 0x02,
    ];

    let (res, consumed) = CompoundRes::unpack(&mut &GOLDEN[..]).unwrap();
    assert_eq!(consumed, GOLDEN.len());
    assert_eq!(res.status, 2);
    assert_eq!(res.results.len(), 2);
    assert_eq!(res.results[0].status, 0);
    assert_eq!(res.results[1].op_code, 15); // LOOKUP
    assert_eq!(res.results[1].status, 2); // NOENT
}

// =========================================================================
// New operation encoding tests (RFC 7530 S16)
// =========================================================================

#[test]
fn argop_access_encodes_opcode_3_and_mask() {
    let op = ArgOp::Access { access: 0x3F };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 8);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 3);
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 0x3F);
}

#[test]
fn argop_close_encodes_seqid_and_stateid() {
    let op = ArgOp::Close { seqid: 7, stateid: Stateid4::from_bytes([0xAA; 16]) };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 24);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 4);
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 7);
    assert_eq!(&buf[8..24], &[0xAA; 16]);
}

#[test]
fn argop_commit_encodes_offset_and_count() {
    let op = ArgOp::Commit { offset: 4096, count: 8192 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 16);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 5);
    assert_eq!(u64::from_be_bytes(buf[4..12].try_into().unwrap()), 4096);
    assert_eq!(u32::from_be_bytes(buf[12..16].try_into().unwrap()), 8192);
}

#[test]
fn argop_delegpurge_encodes_clientid() {
    let op = ArgOp::Delegpurge { clientid: 42 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 7);
    assert_eq!(u64::from_be_bytes(buf[4..12].try_into().unwrap()), 42);
}

#[test]
fn argop_delegreturn_encodes_stateid() {
    let op = ArgOp::Delegreturn { stateid: Stateid4::from_bytes([0xBB; 16]) };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 20);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 8);
    assert_eq!(&buf[4..20], &[0xBB; 16]);
}

#[test]
fn argop_link_encodes_newname() {
    let op = ArgOp::Link { newname: b"link".to_vec() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 4 (string len) + 4 ("link" = 4 bytes, no padding)
    assert_eq!(n, 12);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 11);
}

#[test]
fn argop_lookupp_encodes_opcode_16() {
    let mut buf = Vec::new();
    let n = ArgOp::Lookupp.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 16);
}

#[test]
fn argop_readlink_encodes_opcode_27() {
    let mut buf = Vec::new();
    let n = ArgOp::Readlink.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 27);
}

#[test]
fn argop_remove_encodes_target_name() {
    let op = ArgOp::Remove { target: b"old".to_vec() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 28);
}

#[test]
fn argop_rename_encodes_both_names() {
    let op = ArgOp::Rename { oldname: b"src".to_vec(), newname: b"dst".to_vec() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 4+4 (src/3+pad) + 4+4 (dst/3+pad)
    assert_eq!(n, 20);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 29);
}

#[test]
fn argop_renew_encodes_clientid() {
    let op = ArgOp::Renew { clientid: 99 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 30);
}

#[test]
fn argop_restorefh_encodes_opcode_31() {
    let mut buf = Vec::new();
    let n = ArgOp::Restorefh.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 31);
}

#[test]
fn argop_savefh_encodes_opcode_32() {
    let mut buf = Vec::new();
    let n = ArgOp::Savefh.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 32);
}

#[test]
fn argop_openattr_encodes_createdir_bool() {
    let op = ArgOp::Openattr { createdir: true };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 8);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 19);
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 1);
}

#[test]
fn argop_open_confirm_encodes_stateid_seqid() {
    let op = ArgOp::OpenConfirm { stateid: Stateid4::from_bytes([0xCC; 16]), seqid: 2 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 24);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 20);
    assert_eq!(&buf[4..20], &[0xCC; 16]);
    assert_eq!(u32::from_be_bytes(buf[20..24].try_into().unwrap()), 2);
}

#[test]
fn argop_open_downgrade_encodes_all_fields() {
    let op = ArgOp::OpenDowngrade { stateid: Stateid4::from_bytes([0xDD; 16]), seqid: 3, share_access: 1, share_deny: 0 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 32);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 21);
}

#[test]
fn argop_setclientid_confirm_encodes_clientid_verifier() {
    let op = ArgOp::SetclientidConfirm { clientid: 100, verifier: [0xEE; 8] };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, 20);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 36);
    assert_eq!(u64::from_be_bytes(buf[4..12].try_into().unwrap()), 100);
    assert_eq!(&buf[12..20], &[0xEE; 8]);
}

#[test]
fn argop_write_encodes_stateid_offset_stable_data() {
    let data = vec![0x41, 0x42, 0x43]; // 3 bytes -> needs 1 pad
    let op = ArgOp::Write { stateid: Stateid4::from_bytes([0u8; 16]), offset: 256, stable: StableHow4::FileSync, data };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    // 4 (opcode) + 16 (stateid) + 8 (offset) + 4 (stable) + 4 (data len) + 4 (3 bytes + 1 pad)
    assert_eq!(n, 40);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 38);
}

#[test]
fn argop_illegal_encodes_opcode_10044() {
    let mut buf = Vec::new();
    let n = ArgOp::Illegal.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 10044);
}

#[test]
fn argop_create_encodes_opcode_and_typed_fields() {
    let op = ArgOp::Create { objtype: CreateType4::Dir, objname: b"newdir".to_vec(), createattrs: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 6 (CREATE, RFC 7530 S16.4).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 6);
    // CreateType4::Dir discriminant = 2 (NF4DIR).
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 2);
}

// --- Response decoding for new ops ---

#[test]
fn compound_res_unpacks_access_result() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_ACCESS.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    0x3Fu32.pack(&mut wire).unwrap(); // supported
    0x21u32.pack(&mut wire).unwrap(); // access
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Access { supported, access } => {
            assert_eq!(*supported, 0x3F);
            assert_eq!(*access, 0x21);
        },
        other => panic!("expected ResOpData::Access, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_readlink_result() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_READLINK.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    onc_xdr::pack_string("/target/path", &mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Readlink(link) => assert_eq!(link, b"/target/path"),
        other => panic!("expected ResOpData::Readlink, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_commit_verifier() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_COMMIT.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    wire.extend_from_slice(&[0xAA; 8]); // writeverf
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::CommitVerf(verf) => assert_eq!(verf, &[0xAA; 8]),
        other => panic!("expected ResOpData::CommitVerf, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_write_result() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_WRITE.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    100u32.pack(&mut wire).unwrap(); // count
    2u32.pack(&mut wire).unwrap(); // committed = FILE_SYNC4
    wire.extend_from_slice(&[0xBB; 8]); // writeverf
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::WriteRes { count, committed, writeverf } => {
            assert_eq!(*count, 100);
            assert_eq!(*committed, StableHow4::FileSync);
            assert_eq!(writeverf, &[0xBB; 8]);
        },
        other => panic!("expected ResOpData::WriteRes, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_lookupp_ok() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_LOOKUPP.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results[0].op_code, OP_LOOKUPP);
    assert!(matches!(res.results[0].data, ResOpData::None));
}

#[test]
fn compound_res_unpacks_remove_with_change_info() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_REMOVE.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // change_info4: atomic=true, before=1, after=2
    1u32.pack(&mut wire).unwrap();
    1u64.pack(&mut wire).unwrap();
    2u64.pack(&mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results[0].op_code, OP_REMOVE);
    match &res.results[0].data {
        ResOpData::ChangeInfo(ci) => {
            assert!(ci.atomic);
            assert_eq!(ci.before, 1);
            assert_eq!(ci.after, 2);
        },
        other => panic!("expected ResOpData::ChangeInfo, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_rename_with_two_change_infos() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_RENAME.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // source change_info4
    0u32.pack(&mut wire).unwrap();
    10u64.pack(&mut wire).unwrap();
    11u64.pack(&mut wire).unwrap();
    // target change_info4
    1u32.pack(&mut wire).unwrap();
    20u64.pack(&mut wire).unwrap();
    21u64.pack(&mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results[0].op_code, OP_RENAME);
    match &res.results[0].data {
        ResOpData::RenameInfo { source, target } => {
            assert!(!source.atomic);
            assert_eq!(source.before, 10);
            assert_eq!(source.after, 11);
            assert!(target.atomic);
            assert_eq!(target.before, 20);
            assert_eq!(target.after, 21);
        },
        other => panic!("expected ResOpData::RenameInfo, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_close_stateid() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_CLOSE.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    wire.extend_from_slice(&[0xFF; 16]); // stateid4
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results[0].op_code, OP_CLOSE);
    match &res.results[0].data {
        ResOpData::Stateid(sid) => {
            assert_eq!(sid.seqid, 0xFFFF_FFFF);
            assert_eq!(sid.other, [0xFF; NFS4_OTHER_SIZE]);
        },
        other => panic!("expected ResOpData::Stateid, got {other:?}"),
    }
}

#[test]
fn compound_res_unpacks_setattr_bitmap() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_SETATTR.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    // attrsset bitmap: 2 words
    2u32.pack(&mut wire).unwrap();
    (1u32 << 8).pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results[0].op_code, OP_SETATTR);
    match &res.results[0].data {
        ResOpData::Bitmap(words) => {
            assert_eq!(words.len(), 2);
            assert_eq!(words[0], 1 << 8);
            assert_eq!(words[1], 0);
        },
        other => panic!("expected ResOpData::Bitmap, got {other:?}"),
    }
}

// --- Wire constant value tests ---

#[test]
fn wire_constants_match_rfc7530() {
    assert_eq!(NFS4_FHSIZE, 128, "RFC 7530 S4: max file handle size is 128 bytes");
    assert_eq!(NFS4_VERIFIER_SIZE, 8, "RFC 7530 S2.1: verifier is 8 bytes");
    assert_eq!(NFS4_OTHER_SIZE, 12, "RFC 7530 S2.2.16: stateid other field is 12 bytes");
    assert_eq!(NFS4_OPAQUE_LIMIT, 1024, "RFC 7530 S2.2: opaque limit is 1024 bytes");
}

// --- New Nfs4Status variant round-trip tests ---

#[test]
fn nfs4_status_new_variants_round_trip() {
    let cases: &[(u32, Nfs4Status)] = &[
        (18, Nfs4Status::Xdev),
        (31, Nfs4Status::Mlink),
        (69, Nfs4Status::Dquot),
        (10005, Nfs4Status::TooSmall),
        (10006, Nfs4Status::ServerFault),
        (10007, Nfs4Status::BadType),
        (10008, Nfs4Status::Delay),
        (10009, Nfs4Status::Same),
        (10013, Nfs4Status::Grace),
        (10014, Nfs4Status::FhExpired),
        (10015, Nfs4Status::ShareDenied),
        (10017, Nfs4Status::ClidInuse),
        (10018, Nfs4Status::Resource),
        (10020, Nfs4Status::NoFilehandle),
        (10021, Nfs4Status::MinorVersMismatch),
        (10022, Nfs4Status::StaleClientid),
        (10023, Nfs4Status::StaleStateid),
        (10024, Nfs4Status::OldStateid),
        (10025, Nfs4Status::BadStateid),
        (10026, Nfs4Status::BadSeqid),
        (10027, Nfs4Status::NotSame),
        (10028, Nfs4Status::LockRange),
        (10029, Nfs4Status::Symlink),
        (10030, Nfs4Status::RestoreFh),
        (10031, Nfs4Status::LeaseMoved),
        (10032, Nfs4Status::AttrNotSupp),
        (10033, Nfs4Status::NoGrace),
        (10034, Nfs4Status::ReclaimBad),
        (10035, Nfs4Status::ReclaimConflict),
        (10037, Nfs4Status::LocksHeld),
        (10038, Nfs4Status::Openmode),
        (10039, Nfs4Status::BadOwner),
        (10040, Nfs4Status::BadChar),
        (10041, Nfs4Status::BadName),
        (10042, Nfs4Status::BadRange),
        (10043, Nfs4Status::LockNotSupp),
        (10044, Nfs4Status::OpIllegal),
        (10045, Nfs4Status::Deadlock),
        (10046, Nfs4Status::FileOpen),
        (10047, Nfs4Status::AdminRevoked),
        (10048, Nfs4Status::CbPathDown),
    ];
    for &(raw, expected) in cases {
        let decoded = Nfs4Status::from_u32(raw);
        assert_eq!(decoded, expected, "from_u32({raw}) should yield {expected:?}");
        assert_eq!(decoded.as_u32(), raw, "{expected:?}.as_u32() should yield {raw}");
        assert_eq!(Nfs4Status::from_u32(decoded.as_u32()), expected, "round-trip failed for {raw}");
    }
}

// --- Classification method tests ---

#[test]
fn nfs4_status_is_transient_positive() {
    assert!(Nfs4Status::Io.is_transient());
    assert!(Nfs4Status::Delay.is_transient());
    assert!(Nfs4Status::Resource.is_transient());
    assert!(Nfs4Status::ServerFault.is_transient());
}

#[test]
fn nfs4_status_is_transient_negative() {
    assert!(!Nfs4Status::Perm.is_transient());
    assert!(!Nfs4Status::Acces.is_transient());
    assert!(!Nfs4Status::Stale.is_transient());
    assert!(!Nfs4Status::BadHandle.is_transient());
    assert!(!Nfs4Status::NoEnt.is_transient());
    assert!(!Nfs4Status::Ok.is_transient());
}

#[test]
fn nfs4_status_is_stateid_error_positive() {
    assert!(Nfs4Status::StaleStateid.is_stateid_error());
    assert!(Nfs4Status::OldStateid.is_stateid_error());
    assert!(Nfs4Status::BadStateid.is_stateid_error());
    assert!(Nfs4Status::Expired.is_stateid_error());
    assert!(Nfs4Status::AdminRevoked.is_stateid_error());
}

#[test]
fn nfs4_status_is_stateid_error_negative() {
    assert!(!Nfs4Status::Stale.is_stateid_error());
    assert!(!Nfs4Status::BadHandle.is_stateid_error());
    assert!(!Nfs4Status::Io.is_stateid_error());
    assert!(!Nfs4Status::Ok.is_stateid_error());
}

#[test]
fn nfs4_status_is_lease_error_positive() {
    assert!(Nfs4Status::StaleClientid.is_lease_error());
    assert!(Nfs4Status::Expired.is_lease_error());
    assert!(Nfs4Status::LeaseMoved.is_lease_error());
}

#[test]
fn nfs4_status_is_lease_error_negative() {
    assert!(!Nfs4Status::StaleStateid.is_lease_error());
    assert!(!Nfs4Status::Io.is_lease_error());
    assert!(!Nfs4Status::Ok.is_lease_error());
}

#[test]
fn nfs4_status_is_grace_error_positive() {
    assert!(Nfs4Status::Grace.is_grace_error());
    assert!(Nfs4Status::NoGrace.is_grace_error());
    assert!(Nfs4Status::ReclaimBad.is_grace_error());
    assert!(Nfs4Status::ReclaimConflict.is_grace_error());
}

#[test]
fn nfs4_status_is_grace_error_negative() {
    assert!(!Nfs4Status::Delay.is_grace_error());
    assert!(!Nfs4Status::Expired.is_grace_error());
    assert!(!Nfs4Status::Ok.is_grace_error());
}

#[test]
fn nfs4_status_is_lock_error_positive() {
    assert!(Nfs4Status::Denied.is_lock_error());
    assert!(Nfs4Status::Locked.is_lock_error());
    assert!(Nfs4Status::ShareDenied.is_lock_error());
    assert!(Nfs4Status::BadSeqid.is_lock_error());
    assert!(Nfs4Status::LockRange.is_lock_error());
    assert!(Nfs4Status::LocksHeld.is_lock_error());
    assert!(Nfs4Status::Openmode.is_lock_error());
    assert!(Nfs4Status::BadRange.is_lock_error());
    assert!(Nfs4Status::LockNotSupp.is_lock_error());
    assert!(Nfs4Status::Deadlock.is_lock_error());
}

#[test]
fn nfs4_status_is_lock_error_negative() {
    assert!(!Nfs4Status::Perm.is_lock_error());
    assert!(!Nfs4Status::Acces.is_lock_error());
    assert!(!Nfs4Status::Stale.is_lock_error());
    assert!(!Nfs4Status::Ok.is_lock_error());
}

// --- Single-variant recovery classification tests ---

#[test]
fn nfs4_status_is_grace_positive() {
    assert!(Nfs4Status::Grace.is_grace());
}

#[test]
fn nfs4_status_is_grace_negative() {
    assert!(!Nfs4Status::NoGrace.is_grace());
    assert!(!Nfs4Status::Expired.is_grace());
    assert!(!Nfs4Status::Ok.is_grace());
}

#[test]
fn nfs4_status_is_stale_clientid_positive() {
    assert!(Nfs4Status::StaleClientid.is_stale_clientid());
}

#[test]
fn nfs4_status_is_stale_clientid_negative() {
    assert!(!Nfs4Status::StaleStateid.is_stale_clientid());
    assert!(!Nfs4Status::Expired.is_stale_clientid());
    assert!(!Nfs4Status::Ok.is_stale_clientid());
}

#[test]
fn nfs4_status_is_expired_positive() {
    assert!(Nfs4Status::Expired.is_expired());
}

#[test]
fn nfs4_status_is_expired_negative() {
    assert!(!Nfs4Status::StaleClientid.is_expired());
    assert!(!Nfs4Status::Grace.is_expired());
    assert!(!Nfs4Status::Ok.is_expired());
}

// --- Typed enum Pack/Unpack round-trip tests ---

#[test]
fn stable_how4_round_trips() {
    for (val, expected) in [(0, StableHow4::Unstable), (1, StableHow4::DataSync), (2, StableHow4::FileSync)] {
        let variant = StableHow4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        // Pack/Unpack round-trip.
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = StableHow4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn stable_how4_unknown_catch_all() {
    let variant = StableHow4::from_u32(99);
    assert_eq!(variant, StableHow4::Unknown(99));
    assert_eq!(variant.as_u32(), 99);
    let mut buf = Vec::new();
    variant.pack(&mut buf).unwrap();
    let (decoded, _) = StableHow4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(decoded, StableHow4::Unknown(99));
}

#[test]
fn open_delegation_type4_round_trips() {
    for (val, expected) in [(0, OpenDelegationType4::None), (1, OpenDelegationType4::Read), (2, OpenDelegationType4::Write)] {
        let variant = OpenDelegationType4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = OpenDelegationType4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn open_delegation_type4_unknown_catch_all() {
    let variant = OpenDelegationType4::from_u32(77);
    assert_eq!(variant, OpenDelegationType4::Unknown(77));
    assert_eq!(variant.as_u32(), 77);
}

#[test]
fn create_mode4_round_trips() {
    for (val, expected) in [(0, CreateMode4::Unchecked), (1, CreateMode4::Guarded), (2, CreateMode4::Exclusive)] {
        let variant = CreateMode4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = CreateMode4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn create_mode4_unknown_catch_all() {
    let variant = CreateMode4::from_u32(55);
    assert_eq!(variant, CreateMode4::Unknown(55));
    assert_eq!(variant.as_u32(), 55);
}

#[test]
fn open_type4_round_trips() {
    for (val, expected) in [(0, OpenType4::NoCreate), (1, OpenType4::Create)] {
        let variant = OpenType4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = OpenType4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn open_type4_unknown_catch_all() {
    let variant = OpenType4::from_u32(42);
    assert_eq!(variant, OpenType4::Unknown(42));
    assert_eq!(variant.as_u32(), 42);
}

#[test]
fn open_claim_type4_round_trips() {
    for (val, expected) in [(0, OpenClaimType4::Null), (1, OpenClaimType4::Previous), (2, OpenClaimType4::DelegateCur), (3, OpenClaimType4::DelegatePrev)] {
        let variant = OpenClaimType4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = OpenClaimType4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn open_claim_type4_unknown_catch_all() {
    let variant = OpenClaimType4::from_u32(200);
    assert_eq!(variant, OpenClaimType4::Unknown(200));
    assert_eq!(variant.as_u32(), 200);
}

#[test]
fn lock_type4_round_trips() {
    for (val, expected) in [(1, LockType4::ReadLt), (2, LockType4::WriteLt), (3, LockType4::ReadwLt), (4, LockType4::WritewLt)] {
        let variant = LockType4::from_u32(val);
        assert_eq!(variant, expected);
        assert_eq!(variant.as_u32(), val);
        let mut buf = Vec::new();
        variant.pack(&mut buf).unwrap();
        let (decoded, n) = LockType4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(n, 4);
        assert_eq!(decoded, expected);
    }
}

#[test]
fn lock_type4_unknown_catch_all() {
    // 0 is not a valid LockType4 value per RFC 7530 -- should fall to Unknown.
    let variant = LockType4::from_u32(0);
    assert_eq!(variant, LockType4::Unknown(0));
    assert_eq!(variant.as_u32(), 0);
    let variant = LockType4::from_u32(99);
    assert_eq!(variant, LockType4::Unknown(99));
    assert_eq!(variant.as_u32(), 99);
}

#[test]
fn compound_res_unpacks_no_data_ops() {
    // RESTOREFH, SAVEFH, DELEGPURGE, DELEGRETURN, OPENATTR, RENEW,
    // NVERIFY, VERIFY, RELEASE_LOCKOWNER, ILLEGAL all have no result data.
    let no_data_ops = [OP_RESTOREFH, OP_SAVEFH, OP_DELEGPURGE, OP_DELEGRETURN, OP_OPENATTR, OP_RENEW, OP_NVERIFY, OP_VERIFY, OP_RELEASE_LOCKOWNER, OP_ILLEGAL];
    for &op in &no_data_ops {
        let mut wire = Vec::new();
        0u32.pack(&mut wire).unwrap();
        onc_xdr::pack_string("", &mut wire).unwrap();
        1u32.pack(&mut wire).unwrap();
        op.pack(&mut wire).unwrap();
        0u32.pack(&mut wire).unwrap(); // status OK
        let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
        assert_eq!(res.results.len(), 1, "op {op}: expected 1 result");
        assert_eq!(res.results[0].op_code, op);
        assert!(matches!(res.results[0].data, ResOpData::None), "op {op}: expected ResOpData::None");
    }
}

// --- Phase 2 type tests ---

#[test]
fn stateid4_anonymous_constant() {
    assert_eq!(Stateid4::ANONYMOUS.seqid, 0);
    assert_eq!(Stateid4::ANONYMOUS.other, [0u8; NFS4_OTHER_SIZE]);
}

#[test]
fn stateid4_read_bypass_constant() {
    assert_eq!(Stateid4::READ_BYPASS.seqid, 0xFFFF_FFFF);
    assert_eq!(Stateid4::READ_BYPASS.other, [0xFF; NFS4_OTHER_SIZE]);
}

#[test]
fn stateid4_to_bytes_from_bytes_round_trip() {
    let sid = Stateid4 { seqid: 0x1234_5678, other: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] };
    let bytes = sid.to_bytes();
    let restored = Stateid4::from_bytes(bytes);
    assert_eq!(restored, sid);
}

#[test]
fn stateid4_pack_unpack_round_trip() {
    let sid = Stateid4 { seqid: 42, other: [0xAA; NFS4_OTHER_SIZE] };
    let mut buf = Vec::new();
    let n = sid.pack(&mut buf).unwrap();
    assert_eq!(n, 16);
    assert_eq!(buf.len(), 16);
    let (decoded, consumed) = Stateid4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, 16);
    assert_eq!(decoded, sid);
}

#[test]
fn stateid4_from_array_conversion() {
    let bytes = [0u8; 16];
    let sid: Stateid4 = bytes.into();
    assert_eq!(sid, Stateid4::ANONYMOUS);
    let back: [u8; 16] = sid.into();
    assert_eq!(back, bytes);
}

#[test]
fn stateid4_packed_size_is_16() {
    assert_eq!(Stateid4::ANONYMOUS.packed_size(), 16);
    assert_eq!(Stateid4::READ_BYPASS.packed_size(), 16);
}

#[test]
fn change_info4_unpack_from_bytes() {
    let mut wire = Vec::new();
    // atomic = true (non-zero u32)
    1u32.pack(&mut wire).unwrap();
    // before = 100
    100u64.pack(&mut wire).unwrap();
    // after = 200
    200u64.pack(&mut wire).unwrap();
    let (ci, n) = ChangeInfo4::unpack(&mut &wire[..]).unwrap();
    assert_eq!(n, 20);
    assert!(ci.atomic);
    assert_eq!(ci.before, 100);
    assert_eq!(ci.after, 200);
}

#[test]
fn change_info4_unpack_atomic_false() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // atomic = false
    50u64.pack(&mut wire).unwrap();
    51u64.pack(&mut wire).unwrap();
    let (ci, _) = ChangeInfo4::unpack(&mut &wire[..]).unwrap();
    assert!(!ci.atomic);
    assert_eq!(ci.before, 50);
    assert_eq!(ci.after, 51);
}

#[test]
fn nfs_ftype4_from_u32_all_values() {
    assert_eq!(NfsFtype4::from_u32(1), NfsFtype4::Reg);
    assert_eq!(NfsFtype4::from_u32(2), NfsFtype4::Dir);
    assert_eq!(NfsFtype4::from_u32(3), NfsFtype4::Blk);
    assert_eq!(NfsFtype4::from_u32(4), NfsFtype4::Chr);
    assert_eq!(NfsFtype4::from_u32(5), NfsFtype4::Lnk);
    assert_eq!(NfsFtype4::from_u32(6), NfsFtype4::Sock);
    assert_eq!(NfsFtype4::from_u32(7), NfsFtype4::Fifo);
    assert_eq!(NfsFtype4::from_u32(8), NfsFtype4::AttrDir);
    assert_eq!(NfsFtype4::from_u32(9), NfsFtype4::NamedAttr);
}

#[test]
fn nfs_ftype4_unknown_catch_all() {
    let ft = NfsFtype4::from_u32(0);
    assert_eq!(ft, NfsFtype4::Unknown(0));
    assert_eq!(ft.as_u32(), 0);
    let ft = NfsFtype4::from_u32(99);
    assert_eq!(ft, NfsFtype4::Unknown(99));
    assert_eq!(ft.as_u32(), 99);
}

#[test]
fn nfs_ftype4_pack_unpack_round_trip() {
    for val in 1..=9 {
        let ft = NfsFtype4::from_u32(val);
        let mut buf = Vec::new();
        let n = ft.pack(&mut buf).unwrap();
        assert_eq!(n, 4);
        let (decoded, consumed) = NfsFtype4::unpack(&mut &buf[..]).unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(decoded, ft);
        assert_eq!(decoded.as_u32(), val);
    }
}

#[test]
fn nfs_ftype4_display() {
    assert_eq!(format!("{}", NfsFtype4::Reg), "NF4REG");
    assert_eq!(format!("{}", NfsFtype4::Dir), "NF4DIR");
    assert_eq!(format!("{}", NfsFtype4::Unknown(42)), "NF4UNKNOWN(42)");
}

#[test]
fn open_owner4_pack_unpack_round_trip() {
    let oo = OpenOwner4 { clientid: 0xDEAD_BEEF_CAFE_1234, owner: vec![0x01, 0x02, 0x03] };
    let mut buf = Vec::new();
    let n = oo.pack(&mut buf).unwrap();
    assert_eq!(n, oo.packed_size());
    let (decoded, consumed) = OpenOwner4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded.clientid, oo.clientid);
    assert_eq!(decoded.owner, oo.owner);
}

#[test]
fn open_owner4_empty_owner() {
    let oo = OpenOwner4 { clientid: 1, owner: vec![] };
    let mut buf = Vec::new();
    let n = oo.pack(&mut buf).unwrap();
    // 8 (clientid) + 4 (opaque len=0) = 12
    assert_eq!(n, 12);
    let (decoded, _) = OpenOwner4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(decoded.owner, Vec::<u8>::new());
}

#[test]
fn lock_owner4_pack_unpack_round_trip() {
    let lo = LockOwner4 { clientid: 42, owner: vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE] };
    let mut buf = Vec::new();
    let n = lo.pack(&mut buf).unwrap();
    assert_eq!(n, lo.packed_size());
    let (decoded, consumed) = LockOwner4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded.clientid, lo.clientid);
    assert_eq!(decoded.owner, lo.owner);
}

#[test]
fn nfs_ace4_pack_unpack_round_trip() {
    let ace = NfsAce4 { ace_type: 0, flag: 0x0040, access_mask: 0x001F_01FF, who: "user@domain".to_owned() };
    let mut buf = Vec::new();
    let n = ace.pack(&mut buf).unwrap();
    assert_eq!(n, ace.packed_size());
    let (decoded, consumed) = NfsAce4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded.ace_type, ace.ace_type);
    assert_eq!(decoded.flag, ace.flag);
    assert_eq!(decoded.access_mask, ace.access_mask);
    assert_eq!(decoded.who, ace.who);
}

#[test]
fn nfs_ace4_short_who_with_padding() {
    // "a" is 1 byte -> 3 bytes XDR padding.
    let ace = NfsAce4 { ace_type: 1, flag: 0, access_mask: 0, who: "a".to_owned() };
    let mut buf = Vec::new();
    let n = ace.pack(&mut buf).unwrap();
    // 4 (type) + 4 (flag) + 4 (mask) + 4 (string len) + 4 (1 byte + 3 pad) = 20
    assert_eq!(n, 20);
    let (decoded, consumed) = NfsAce4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, 20);
    assert_eq!(decoded.who, "a");
}

// --- Phase 2b tests ---

#[test]
fn create_type4_pack_dir() {
    let ct = CreateType4::Dir;
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 2); // NF4DIR
}

#[test]
fn create_type4_pack_sock() {
    let ct = CreateType4::Sock;
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 6); // NF4SOCK
}

#[test]
fn create_type4_pack_fifo() {
    let ct = CreateType4::Fifo;
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 7); // NF4FIFO
}

#[test]
fn create_type4_pack_lnk() {
    let ct = CreateType4::Lnk(b"/target".to_vec());
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    // 4 (disc) + 4 (string len) + 8 ("/target" = 7 bytes + 1 pad)
    assert_eq!(n, 16);
    assert_eq!(n, ct.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 5); // NF4LNK
}

#[test]
fn create_type4_pack_blk() {
    let ct = CreateType4::Blk { specdata1: 8, specdata2: 0 };
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    assert_eq!(n, 12); // 4 (disc) + 4 + 4
    assert_eq!(n, ct.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 3); // NF4BLK
}

#[test]
fn create_type4_pack_chr() {
    let ct = CreateType4::Chr { specdata1: 1, specdata2: 3 };
    let mut buf = Vec::new();
    let n = ct.pack(&mut buf).unwrap();
    assert_eq!(n, 12);
    assert_eq!(n, ct.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 4); // NF4CHR
}

#[test]
fn locker4_new_lock_owner_pack() {
    let locker = Locker4::NewLockOwner { open_seqid: 1, open_stateid: Stateid4::ANONYMOUS, lock_seqid: 0, lock_owner: LockOwner4 { clientid: 42, owner: vec![0x01] } };
    let mut buf = Vec::new();
    let n = locker.pack(&mut buf).unwrap();
    assert_eq!(n, locker.packed_size());
    // Discriminant should be TRUE (1)
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 1);
}

#[test]
fn locker4_exist_lock_owner_pack() {
    let locker = Locker4::ExistLockOwner { lock_stateid: Stateid4::ANONYMOUS, lock_seqid: 5 };
    let mut buf = Vec::new();
    let n = locker.pack(&mut buf).unwrap();
    assert_eq!(n, locker.packed_size());
    // Discriminant should be FALSE (0)
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 0);
    // 4 (disc) + 16 (stateid) + 4 (seqid) = 24
    assert_eq!(n, 24);
}

#[test]
fn open_claim4_null_pack() {
    let claim = OpenClaim4::Null(b"testfile".to_vec());
    let mut buf = Vec::new();
    let n = claim.pack(&mut buf).unwrap();
    assert_eq!(n, claim.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 0); // CLAIM_NULL
}

#[test]
fn open_claim4_previous_pack() {
    let claim = OpenClaim4::Previous(OpenDelegationType4::Read);
    let mut buf = Vec::new();
    let n = claim.pack(&mut buf).unwrap();
    assert_eq!(n, 8); // 4 (claim_type) + 4 (deleg_type)
    assert_eq!(n, claim.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 1); // CLAIM_PREVIOUS
}

#[test]
fn open_flag4_no_create_pack() {
    let flag = OpenFlag4::NoCreate;
    let mut buf = Vec::new();
    let n = flag.pack(&mut buf).unwrap();
    assert_eq!(n, 4);
    assert_eq!(n, flag.packed_size());
    let (disc, _) = u32::unpack(&mut &buf[..]).unwrap();
    assert_eq!(disc, 0); // OPEN4_NOCREATE
}

#[test]
fn fattr4_pack_unpack_round_trip_empty() {
    let fa = Fattr4 { bitmap: AttrRequest::empty(), attrvals: vec![] };
    let mut buf = Vec::new();
    let n = fa.pack(&mut buf).unwrap();
    assert_eq!(n, fa.packed_size());
    let (decoded, consumed) = Fattr4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded.attrvals, Vec::<u8>::new());
    assert_eq!(decoded.bitmap.words.len(), 2);
}

#[test]
fn fattr4_pack_with_fsid_bitmap() {
    let fa = Fattr4 { bitmap: AttrRequest::fsid_only(), attrvals: vec![0xDE, 0xAD] };
    let mut buf = Vec::new();
    let n = fa.pack(&mut buf).unwrap();
    assert_eq!(n, fa.packed_size());
    let (decoded, consumed) = Fattr4::unpack(&mut &buf[..]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded.bitmap.words[0], 1 << 8);
    assert_eq!(decoded.attrvals, vec![0xDE, 0xAD]);
}

#[test]
fn compound_res_multi_op_with_new_ops() {
    // PUTROOTFH + LOOKUPP + ACCESS + READLINK + SAVEFH + GETFH
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    6u32.pack(&mut wire).unwrap(); // 6 results
    // PUTROOTFH OK
    OP_PUTROOTFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // LOOKUPP OK
    OP_LOOKUPP.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // ACCESS OK: supported=0x3F, access=0x01
    OP_ACCESS.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    0x3Fu32.pack(&mut wire).unwrap();
    0x01u32.pack(&mut wire).unwrap();
    // READLINK OK: "/etc"
    OP_READLINK.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("/etc", &mut wire).unwrap();
    // SAVEFH OK
    OP_SAVEFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // GETFH OK + handle
    OP_GETFH.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    pack_opaque(&[0xCA, 0xFE], &mut wire).unwrap();

    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results.len(), 6);
    assert!(matches!(res.results[0].data, ResOpData::None)); // PUTROOTFH
    assert!(matches!(res.results[1].data, ResOpData::None)); // LOOKUPP
    match &res.results[2].data {
        ResOpData::Access { supported, access } => {
            assert_eq!(*supported, 0x3F);
            assert_eq!(*access, 0x01);
        },
        other => panic!("expected Access, got {other:?}"),
    }
    match &res.results[3].data {
        ResOpData::Readlink(link) => assert_eq!(link, b"/etc"),
        other => panic!("expected Readlink, got {other:?}"),
    }
    assert!(matches!(res.results[4].data, ResOpData::None)); // SAVEFH
    match &res.results[5].data {
        ResOpData::Fh(fh) => assert_eq!(fh.as_slice(), &[0xCA, 0xFE]),
        other => panic!("expected Fh, got {other:?}"),
    }
}

// =========================================================================
// Phase 3a: Typed ArgOp variant encoding tests
// =========================================================================

#[test]
fn argop_create_dir_wire_layout() {
    let op = ArgOp::Create { objtype: CreateType4::Dir, objname: b"subdir".to_vec(), createattrs: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    let mut off = 0;
    // Opcode = 6 (CREATE).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 6);
    off += 4;
    // CreateType4::Dir = 2 (NF4DIR).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 2);
    off += 4;
    // objname "subdir" = XDR string len 6.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 6);
    off += 4;
    assert_eq!(&buf[off..off + 6], b"subdir");
}

#[test]
fn argop_create_symlink_wire_layout() {
    let op = ArgOp::Create { objtype: CreateType4::Lnk(b"/tmp".to_vec()), objname: b"mylink".to_vec(), createattrs: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 6.
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 6);
    // CreateType4::Lnk = 5.
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 5);
}

#[test]
fn argop_lock_wire_layout() {
    let op = ArgOp::Lock { locktype: LockType4::WriteLt, reclaim: false, offset: 0x100, length: 0x200, locker: Locker4::ExistLockOwner { lock_stateid: Stateid4::ANONYMOUS, lock_seqid: 3 } };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    let mut off = 0;
    // Opcode = 12 (LOCK).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 12);
    off += 4;
    // LockType4::WriteLt = 2.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 2);
    off += 4;
    // reclaim = false (0).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 0);
    off += 4;
    // offset.
    assert_eq!(u64::from_be_bytes(buf[off..off + 8].try_into().unwrap()), 0x100);
    off += 8;
    // length.
    assert_eq!(u64::from_be_bytes(buf[off..off + 8].try_into().unwrap()), 0x200);
}

#[test]
fn argop_lockt_wire_layout() {
    let op = ArgOp::Lockt { locktype: LockType4::ReadLt, offset: 0, length: 0, owner: LockOwner4 { clientid: 42, owner: vec![0x01, 0x02] } };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 13 (LOCKT).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 13);
    // LockType4::ReadLt = 1.
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 1);
    // offset = 0.
    assert_eq!(u64::from_be_bytes(buf[8..16].try_into().unwrap()), 0);
    // length = 0.
    assert_eq!(u64::from_be_bytes(buf[16..24].try_into().unwrap()), 0);
}

#[test]
fn argop_locku_wire_layout() {
    let sid = Stateid4 { seqid: 7, other: [0xAA; NFS4_OTHER_SIZE] };
    let op = ArgOp::Locku { locktype: LockType4::WriteLt, seqid: 5, lock_stateid: sid, offset: 1024, length: 2048 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 14 (LOCKU).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 14);
    // LockType4::WriteLt = 2.
    assert_eq!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 2);
    // seqid = 5.
    assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 5);
    // stateid at [12..28] -- verify seqid part.
    assert_eq!(u32::from_be_bytes(buf[12..16].try_into().unwrap()), 7);
    // offset at [28..36].
    assert_eq!(u64::from_be_bytes(buf[28..36].try_into().unwrap()), 1024);
    // length at [36..44].
    assert_eq!(u64::from_be_bytes(buf[36..44].try_into().unwrap()), 2048);
}

#[test]
fn argop_nverify_wire_layout() {
    let op = ArgOp::Nverify { obj_attributes: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 17 (NVERIFY).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 17);
}

#[test]
fn argop_open_wire_layout() {
    let op = ArgOp::Open { seqid: 1, share_access: 1, share_deny: 0, owner: OpenOwner4 { clientid: 0, owner: b"nfswolf".to_vec() }, openhow: OpenFlag4::NoCreate, claim: OpenClaim4::Null(b"test.txt".to_vec()) };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    let mut off = 0;
    // Opcode = 18 (OPEN).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 18);
    off += 4;
    // seqid = 1.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 1);
    off += 4;
    // share_access = 1 (OPEN4_SHARE_ACCESS_READ).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 1);
    off += 4;
    // share_deny = 0 (OPEN4_SHARE_DENY_NONE).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 0);
    off += 4;
    // open_owner4: clientid = 0.
    assert_eq!(u64::from_be_bytes(buf[off..off + 8].try_into().unwrap()), 0);
    off += 8;
    // open_owner4: owner opaque len = 7 ("nfswolf").
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 7);
    off += 4;
    assert_eq!(&buf[off..off + 7], b"nfswolf");
}

#[test]
fn argop_setattr_wire_layout() {
    let op = ArgOp::Setattr { stateid: Stateid4::ANONYMOUS, obj_attributes: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 34 (SETATTR).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 34);
    // Stateid at [4..20] = anonymous (all zeros).
    assert_eq!(&buf[4..20], &[0u8; 16]);
}

#[test]
fn argop_setclientid_wire_layout() {
    let op = ArgOp::Setclientid { client_verifier: [0x6E, 0x66, 0x73, 0x77, 0x6F, 0x6C, 0x66, 0x00], client_id: b"testclient".to_vec(), cb_program: 0x4000_0000, cb_netid: "tcp".to_owned(), cb_addr: "1.2.3.4.0.1".to_owned(), callback_ident: 1 };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    let mut off = 0;
    // Opcode = 35 (SETCLIENTID).
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 35);
    off += 4;
    // 8-byte verifier = "nfswolf\0".
    assert_eq!(&buf[off..off + 8], &[0x6E, 0x66, 0x73, 0x77, 0x6F, 0x6C, 0x66, 0x00]);
    off += 8;
    // client_id opaque: len = 10.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 10);
    off += 4;
    assert_eq!(&buf[off..off + 10], b"testclient");
    off += 12; // 10 bytes data + 2 bytes padding
    // cb_program = 0x40000000.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 0x4000_0000);
    off += 4;
    // cb_netid "tcp" = XDR string len 3.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 3);
    off += 4;
    assert_eq!(&buf[off..off + 3], b"tcp");
    off += 4; // 3 bytes + 1 pad
    // cb_addr "1.2.3.4.0.1" = XDR string len 11.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 11);
    off += 4;
    assert_eq!(&buf[off..off + 11], b"1.2.3.4.0.1");
    off += 12; // 11 bytes + 1 pad
    // callback_ident = 1.
    assert_eq!(u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()), 1);
}

#[test]
fn argop_verify_wire_layout() {
    let op = ArgOp::Verify { obj_attributes: Fattr4::default() };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 37 (VERIFY).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 37);
}

#[test]
fn argop_release_lockowner_wire_layout() {
    let op = ArgOp::ReleaseLockowner { lock_owner: LockOwner4 { clientid: 99, owner: vec![0xAB, 0xCD] } };
    let mut buf = Vec::new();
    let n = op.pack(&mut buf).unwrap();
    assert_eq!(n, op.packed_size());
    // Opcode = 39 (RELEASE_LOCKOWNER).
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 39);
    // LockOwner4: clientid = 99.
    assert_eq!(u64::from_be_bytes(buf[4..12].try_into().unwrap()), 99);
    // Owner opaque len = 2.
    assert_eq!(u32::from_be_bytes(buf[12..16].try_into().unwrap()), 2);
    assert_eq!(&buf[16..18], &[0xAB, 0xCD]);
}

#[test]
fn builder_setclientid_produces_typed_variant() {
    let ops = CompoundBuilder::new().setclientid("probe", "0.0.0.0.0.0").build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Setclientid { client_verifier, client_id, cb_program, cb_netid, cb_addr, callback_ident } => {
            assert_eq!(client_verifier, &[0x6E, 0x66, 0x73, 0x77, 0x6F, 0x6C, 0x66, 0x00]);
            assert_eq!(client_id, b"probe");
            assert_eq!(*cb_program, 0x4000_0000);
            assert_eq!(cb_netid, "tcp");
            assert_eq!(cb_addr, "0.0.0.0.0.0");
            assert_eq!(*callback_ident, 1);
        },
        other => panic!("expected ArgOp::Setclientid, got {other:?}"),
    }
}

#[test]
fn builder_open_read_produces_typed_variant() {
    let ops = CompoundBuilder::new().open_read("test.txt").build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Open { seqid, share_access, share_deny, owner, openhow, claim } => {
            assert_eq!(*seqid, 1);
            assert_eq!(*share_access, 1);
            assert_eq!(*share_deny, 0);
            assert_eq!(owner.clientid, 0);
            assert_eq!(owner.owner, b"nfswolf");
            assert!(matches!(openhow, OpenFlag4::NoCreate));
            match claim {
                OpenClaim4::Null(name) => assert_eq!(name, b"test.txt"),
                other => panic!("expected OpenClaim4::Null, got {other:?}"),
            }
        },
        other => panic!("expected ArgOp::Open, got {other:?}"),
    }
}

#[test]
fn builder_setclientid_wire_compatible_with_old_encoding() {
    // The typed variant must produce the exact same wire bytes as the old
    // encode_setclientid() helper did.
    let ops = CompoundBuilder::new().setclientid("nfswolf-probe", "10.0.0.1.8.1").build();
    let mut buf = Vec::new();
    ops[0].pack(&mut buf).unwrap();
    // Verify the wire starts with opcode 35.
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 35);
    // Verify packed_size matches actual.
    assert_eq!(ops[0].packed_size(), buf.len());
}

#[test]
fn builder_open_read_wire_compatible_with_old_encoding() {
    let ops = CompoundBuilder::new().open_read("shadow").build();
    let mut buf = Vec::new();
    ops[0].pack(&mut buf).unwrap();
    // Verify the wire starts with opcode 18.
    assert_eq!(u32::from_be_bytes(buf[0..4].try_into().unwrap()), 18);
    assert_eq!(ops[0].packed_size(), buf.len());
}

// =========================================================================
// Phase 3b: Response decoder tests
// =========================================================================

#[test]
fn decode_lockt_result_void() {
    // LOCKT on NFS4_OK has no response body (VOID).
    let (data, n) = decode_op_result_data(OP_LOCKT, &mut &[][..]).unwrap();
    assert_eq!(n, 0);
    assert!(matches!(data, ResOpData::None));
}

#[test]
fn decode_setclientid_result() {
    let mut wire = Vec::new();
    0xDEAD_BEEF_CAFE_1234u64.pack(&mut wire).unwrap(); // clientid
    wire.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]); // verifier
    let (data, n) = decode_op_result_data(OP_SETCLIENTID, &mut &wire[..]).unwrap();
    assert_eq!(n, 16);
    match data {
        ResOpData::Setclientid { clientid, confirm_verifier } => {
            assert_eq!(clientid, 0xDEAD_BEEF_CAFE_1234);
            assert_eq!(confirm_verifier, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        },
        other => panic!("expected Setclientid, got {other:?}"),
    }
}

#[test]
fn decode_lock_result_stateid() {
    let sid = Stateid4 { seqid: 42, other: [0xAA; NFS4_OTHER_SIZE] };
    let mut wire = Vec::new();
    sid.pack(&mut wire).unwrap();
    let (data, n) = decode_op_result_data(OP_LOCK, &mut &wire[..]).unwrap();
    assert_eq!(n, 16);
    match data {
        ResOpData::Stateid(decoded) => assert_eq!(decoded, sid),
        other => panic!("expected Stateid, got {other:?}"),
    }
}

#[test]
fn decode_create_result() {
    let mut wire = Vec::new();
    // change_info4: atomic=true, before=100, after=200
    1u32.pack(&mut wire).unwrap();
    100u64.pack(&mut wire).unwrap();
    200u64.pack(&mut wire).unwrap();
    // bitmap4: 2 words
    2u32.pack(&mut wire).unwrap();
    0x0100u32.pack(&mut wire).unwrap(); // word 0
    0u32.pack(&mut wire).unwrap(); // word 1
    let (data, _) = decode_op_result_data(OP_CREATE, &mut &wire[..]).unwrap();
    match data {
        ResOpData::Create { cinfo, attrset } => {
            assert!(cinfo.atomic);
            assert_eq!(cinfo.before, 100);
            assert_eq!(cinfo.after, 200);
            assert_eq!(attrset, vec![0x0100, 0]);
        },
        other => panic!("expected Create, got {other:?}"),
    }
}

#[test]
fn decode_open_result_delegate_none() {
    let mut wire = Vec::new();
    // stateid4
    let sid = Stateid4 { seqid: 1, other: [0xBB; NFS4_OTHER_SIZE] };
    sid.pack(&mut wire).unwrap();
    // change_info4
    0u32.pack(&mut wire).unwrap(); // atomic=false
    50u64.pack(&mut wire).unwrap();
    51u64.pack(&mut wire).unwrap();
    // rflags
    0x0004u32.pack(&mut wire).unwrap(); // OPEN4_RESULT_CONFIRM
    // bitmap4 attrset: 1 word
    1u32.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    // delegation: OPEN_DELEGATE_NONE
    0u32.pack(&mut wire).unwrap();
    let (data, _) = decode_op_result_data(OP_OPEN, &mut &wire[..]).unwrap();
    match data {
        ResOpData::Open { stateid, cinfo, rflags, attrset, delegation } => {
            assert_eq!(stateid, sid);
            assert!(!cinfo.atomic);
            assert_eq!(cinfo.before, 50);
            assert_eq!(cinfo.after, 51);
            assert_eq!(rflags, 0x0004);
            assert_eq!(attrset, vec![0]);
            assert!(matches!(delegation, OpenDelegation4::None));
        },
        other => panic!("expected Open, got {other:?}"),
    }
}

#[test]
fn decode_open_result_delegate_read() {
    let mut wire = Vec::new();
    // stateid4
    Stateid4::ANONYMOUS.pack(&mut wire).unwrap();
    // change_info4
    1u32.pack(&mut wire).unwrap();
    10u64.pack(&mut wire).unwrap();
    11u64.pack(&mut wire).unwrap();
    // rflags
    0u32.pack(&mut wire).unwrap();
    // bitmap4 attrset: 0 words
    0u32.pack(&mut wire).unwrap();
    // delegation: OPEN_DELEGATE_READ (1)
    1u32.pack(&mut wire).unwrap();
    // delegation stateid
    let del_sid = Stateid4 { seqid: 77, other: [0xCC; NFS4_OTHER_SIZE] };
    del_sid.pack(&mut wire).unwrap();
    // recall = true
    1u32.pack(&mut wire).unwrap();
    // nfsace4: type=0(ALLOW), flag=0, mask=0x1F01FF, who="EVERYONE@"
    let ace = NfsAce4 { ace_type: 0, flag: 0, access_mask: 0x1F_01FF, who: "EVERYONE@".to_owned() };
    ace.pack(&mut wire).unwrap();
    let (data, _) = decode_op_result_data(OP_OPEN, &mut &wire[..]).unwrap();
    match data {
        ResOpData::Open { delegation, .. } => match delegation {
            OpenDelegation4::Read(ReadDelegation4 { stateid, recall, permissions: decoded_ace }) => {
                assert_eq!(stateid, del_sid);
                assert!(recall);
                assert_eq!(decoded_ace.who, "EVERYONE@");
                assert_eq!(decoded_ace.access_mask, 0x1F_01FF);
            },
            other => panic!("expected OpenDelegation4::Read, got {other:?}"),
        },
        other => panic!("expected Open, got {other:?}"),
    }
}

#[test]
fn decode_link_result_change_info() {
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // atomic=false
    30u64.pack(&mut wire).unwrap();
    31u64.pack(&mut wire).unwrap();
    let (data, _) = decode_op_result_data(OP_LINK, &mut &wire[..]).unwrap();
    match data {
        ResOpData::ChangeInfo(ci) => {
            assert!(!ci.atomic);
            assert_eq!(ci.before, 30);
            assert_eq!(ci.after, 31);
        },
        other => panic!("expected ChangeInfo, got {other:?}"),
    }
}

#[test]
fn decode_rename_result_two_change_infos() {
    let mut wire = Vec::new();
    // source
    1u32.pack(&mut wire).unwrap();
    100u64.pack(&mut wire).unwrap();
    101u64.pack(&mut wire).unwrap();
    // target
    0u32.pack(&mut wire).unwrap();
    200u64.pack(&mut wire).unwrap();
    201u64.pack(&mut wire).unwrap();
    let (data, _) = decode_op_result_data(OP_RENAME, &mut &wire[..]).unwrap();
    match data {
        ResOpData::RenameInfo { source, target } => {
            assert!(source.atomic);
            assert_eq!(source.before, 100);
            assert_eq!(source.after, 101);
            assert!(!target.atomic);
            assert_eq!(target.before, 200);
            assert_eq!(target.after, 201);
        },
        other => panic!("expected RenameInfo, got {other:?}"),
    }
}

#[test]
fn decode_close_returns_stateid() {
    let sid = Stateid4 { seqid: 5, other: [0xDD; NFS4_OTHER_SIZE] };
    let mut wire = Vec::new();
    sid.pack(&mut wire).unwrap();
    let (data, n) = decode_op_result_data(OP_CLOSE, &mut &wire[..]).unwrap();
    assert_eq!(n, 16);
    match data {
        ResOpData::Stateid(decoded) => assert_eq!(decoded, sid),
        other => panic!("expected Stateid, got {other:?}"),
    }
}

#[test]
fn decode_setattr_returns_bitmap() {
    let mut wire = Vec::new();
    3u32.pack(&mut wire).unwrap(); // 3 bitmap words
    0x0100u32.pack(&mut wire).unwrap();
    0x0200u32.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    let (data, _) = decode_op_result_data(OP_SETATTR, &mut &wire[..]).unwrap();
    match data {
        ResOpData::Bitmap(words) => {
            assert_eq!(words.len(), 3);
            assert_eq!(words[0], 0x0100);
            assert_eq!(words[1], 0x0200);
            assert_eq!(words[2], 0);
        },
        other => panic!("expected Bitmap, got {other:?}"),
    }
}

#[test]
fn decode_setclientid_confirm_is_void() {
    // SETCLIENTID_CONFIRM on NFS4_OK has no result body.
    let (data, n) = decode_op_result_data(OP_SETCLIENTID_CONFIRM, &mut &[][..]).unwrap();
    assert_eq!(n, 0);
    assert!(matches!(data, ResOpData::None));
}

// =========================================================================
// Phase 4: Generalized GETATTR / READDIR attribute decoder
// =========================================================================

#[test]
fn decode_fattr4_empty_bitmap() {
    let decoded = decode_fattr4(&[], &[]);
    assert!(decoded.is_empty());
    assert!(decoded.ftype.is_none());
    assert!(decoded.fsid.is_none());
    assert!(decoded.sec_label.is_none());
}

#[test]
fn decode_fattr4_type_and_size_only() {
    // Bitmap: word 0 = bit 1 (type) | bit 4 (size).
    let bitmap = [((1u32 << 1) | (1 << 4))];
    let mut attrvals = Vec::new();
    // type = NF4DIR = 2
    2u32.pack(&mut attrvals).unwrap();
    // size = 4096
    4096u64.pack(&mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    assert_eq!(decoded.ftype, Some(NfsFtype4::Dir));
    assert_eq!(decoded.size, Some(4096));
    assert!(decoded.change.is_none());
    assert!(decoded.fsid.is_none());
    assert!(decoded.fileid.is_none());
}

#[test]
fn decode_fattr4_fsid_only_backward_compatible() {
    // Same bitmap as AttrRequest::fsid_only(): word 0 bit 8 only.
    let bitmap = [1u32 << 8, 0u32];
    let mut attrvals = Vec::new();
    100u64.pack(&mut attrvals).unwrap(); // major
    200u64.pack(&mut attrvals).unwrap(); // minor

    let decoded = decode_fattr4(&bitmap, &attrvals);
    assert_eq!(decoded.fsid, Some((100, 200)));
    // Everything else should be None.
    assert!(decoded.ftype.is_none());
    assert!(decoded.mode.is_none());
}

#[test]
fn decode_fattr4_full_shell_attrs() {
    // Build attrvals for the full shell_attrs() bitmap.
    let ar = AttrRequest::shell_attrs();
    let bitmap = &ar.words;
    let mut attrvals = Vec::new();

    // Word 0 attributes in bit order: type(1), change(3), size(4), fsid(8), fileid(20).
    2u32.pack(&mut attrvals).unwrap(); // type = NF4DIR
    999u64.pack(&mut attrvals).unwrap(); // change
    8192u64.pack(&mut attrvals).unwrap(); // size
    1u64.pack(&mut attrvals).unwrap(); // fsid major
    0u64.pack(&mut attrvals).unwrap(); // fsid minor
    12345u64.pack(&mut attrvals).unwrap(); // fileid

    // Word 1 attributes in bit order: mode(1), numlinks(3), owner(4),
    //   owner_group(5), rawdev(9), time_access(15), time_metadata(20),
    //   time_modify(21).
    0o755u32.pack(&mut attrvals).unwrap(); // mode
    2u32.pack(&mut attrvals).unwrap(); // numlinks
    onc_xdr::pack_string("root", &mut attrvals).unwrap(); // owner
    onc_xdr::pack_string("wheel", &mut attrvals).unwrap(); // owner_group
    8u32.pack(&mut attrvals).unwrap(); // rawdev: specdata1 (major)
    1u32.pack(&mut attrvals).unwrap(); // rawdev: specdata2 (minor)
    // time_access: nfstime4 = i64 seconds + u32 nseconds
    1700000000i64.pack(&mut attrvals).unwrap();
    123456u32.pack(&mut attrvals).unwrap();
    // time_metadata
    1700000100i64.pack(&mut attrvals).unwrap();
    654321u32.pack(&mut attrvals).unwrap();
    // time_modify
    1700000200i64.pack(&mut attrvals).unwrap();
    111222u32.pack(&mut attrvals).unwrap();

    let decoded = decode_fattr4(bitmap, &attrvals);
    assert_eq!(decoded.ftype, Some(NfsFtype4::Dir));
    assert_eq!(decoded.change, Some(999));
    assert_eq!(decoded.size, Some(8192));
    assert_eq!(decoded.fsid, Some((1, 0)));
    assert_eq!(decoded.fileid, Some(12345));
    assert_eq!(decoded.mode, Some(0o755));
    assert_eq!(decoded.numlinks, Some(2));
    assert_eq!(decoded.owner.as_deref(), Some("root"));
    assert_eq!(decoded.owner_group.as_deref(), Some("wheel"));
    assert_eq!(decoded.rawdev, Some((8, 1)));
    assert_eq!(decoded.time_access, Some((1_700_000_000, 123_456)));
    assert_eq!(decoded.time_metadata, Some((1_700_000_100, 654_321)));
    assert_eq!(decoded.time_modify, Some((1_700_000_200, 111_222)));
    assert!(decoded.sec_label.is_none());
    assert!(decoded.lease_time.is_none());
}

#[test]
fn decode_fattr4_sec_label_only() {
    // Bitmap: word 2 bit 16 (attr 80), words 0 and 1 are zero.
    let bitmap = [0u32, 0u32, 1u32 << 16];
    let mut attrvals = Vec::new();
    42u32.pack(&mut attrvals).unwrap(); // lfs
    7u32.pack(&mut attrvals).unwrap(); // pi
    let label = b"system_u:object_r:nfs_t:s0";
    pack_opaque(label, &mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    assert!(decoded.ftype.is_none());
    let sl = decoded.sec_label.as_ref().unwrap();
    assert_eq!(sl.lfs, 42);
    assert_eq!(sl.pi, 7);
    assert_eq!(sl.label, label);
}

#[test]
fn attr_request_shell_attrs_bits() {
    let ar = AttrRequest::shell_attrs();
    assert_eq!(ar.words.len(), 2);
    // Word 0: bits 1, 3, 4, 8, 20
    let w0 = ar.words[0];
    assert_ne!(w0 & (1 << 1), 0, "type bit");
    assert_ne!(w0 & (1 << 3), 0, "change bit");
    assert_ne!(w0 & (1 << 4), 0, "size bit");
    assert_ne!(w0 & (1 << 8), 0, "fsid bit");
    assert_ne!(w0 & (1 << 20), 0, "fileid bit");
    // Word 1: bits 1, 3, 4, 5, 15, 20, 21 (attrs 33, 35, 36, 37, 47, 52, 53)
    let w1 = ar.words[1];
    assert_ne!(w1 & (1 << 1), 0, "mode bit");
    assert_ne!(w1 & (1 << 3), 0, "numlinks bit");
    assert_ne!(w1 & (1 << 4), 0, "owner bit");
    assert_ne!(w1 & (1 << 5), 0, "owner_group bit");
    assert_ne!(w1 & (1 << 15), 0, "time_access bit");
    assert_ne!(w1 & (1 << 20), 0, "time_metadata bit");
    assert_ne!(w1 & (1 << 21), 0, "time_modify bit");
    assert_eq!(w1 & (1 << 19), 0, "time_delta (attr 51) is not wanted");
}

#[test]
fn attr_request_shell_attrs_with_fh_bits() {
    let ar = AttrRequest::shell_attrs_with_fh();
    let w0 = ar.words[0];
    // Must include filehandle (bit 19) on top of shell_attrs.
    assert_ne!(w0 & (1 << 19), 0, "filehandle bit");
    // All shell_attrs bits should still be present.
    assert_ne!(w0 & (1 << 1), 0, "type bit");
    assert_ne!(w0 & (1 << 8), 0, "fsid bit");
}

#[test]
fn getattr_decode_round_trip_full() {
    // Build a COMPOUND response with GETATTR carrying shell_attrs.
    let ar = AttrRequest::shell_attrs();
    let mut attrvals = Vec::new();
    // type = NF4REG
    1u32.pack(&mut attrvals).unwrap();
    // change
    42u64.pack(&mut attrvals).unwrap();
    // size
    1024u64.pack(&mut attrvals).unwrap();
    // fsid
    10u64.pack(&mut attrvals).unwrap();
    20u64.pack(&mut attrvals).unwrap();
    // fileid
    99u64.pack(&mut attrvals).unwrap();
    // mode
    0o644u32.pack(&mut attrvals).unwrap();
    // numlinks
    1u32.pack(&mut attrvals).unwrap();
    // owner
    onc_xdr::pack_string("nobody", &mut attrvals).unwrap();
    // owner_group
    onc_xdr::pack_string("nogroup", &mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap(); // rawdev: specdata1 (major)
    0u32.pack(&mut attrvals).unwrap(); // rawdev: specdata2 (minor)
    // time_access
    1000i64.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap();
    // time_metadata
    2000i64.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap();
    // time_modify
    3000i64.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap();

    // Build COMPOUND response wire bytes.
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // status OK
    onc_xdr::pack_string("", &mut wire).unwrap(); // tag
    1u32.pack(&mut wire).unwrap(); // 1 op
    OP_GETATTR.pack(&mut wire).unwrap(); // op code
    0u32.pack(&mut wire).unwrap(); // op status OK
    // Bitmap
    (ar.words.len() as u32).pack(&mut wire).unwrap();
    for &w in &ar.words {
        w.pack(&mut wire).unwrap();
    }
    // attrvals opaque
    pack_opaque(&attrvals, &mut wire).unwrap();

    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    assert_eq!(res.results.len(), 1);
    match &res.results[0].data {
        ResOpData::Getattr(attrs) => {
            assert_eq!(attrs.ftype, Some(NfsFtype4::Reg));
            assert_eq!(attrs.change, Some(42));
            assert_eq!(attrs.size, Some(1024));
            assert_eq!(attrs.fsid, Some((10, 20)));
            assert_eq!(attrs.fileid, Some(99));
            assert_eq!(attrs.mode, Some(0o644));
            assert_eq!(attrs.numlinks, Some(1));
            assert_eq!(attrs.owner.as_deref(), Some("nobody"));
            assert_eq!(attrs.owner_group.as_deref(), Some("nogroup"));
            assert_eq!(attrs.rawdev, Some((0, 0)));
            assert_eq!(attrs.time_access, Some((1000, 0)));
            assert_eq!(attrs.time_metadata, Some((2000, 0)));
            assert_eq!(attrs.time_modify, Some((3000, 0)));
        },
        other => panic!("expected ResOpData::Getattr, got {other:?}"),
    }
}

#[test]
fn readdir_decode_with_entry_attrs() {
    // Build a READDIR response where entries carry type+size attributes.
    let entry_bitmap: Vec<u32> = vec![(1u32 << 1) | (1 << 4)]; // type + size
    let mut entry_attrvals = Vec::new();
    1u32.pack(&mut entry_attrvals).unwrap(); // type = NF4REG
    2048u64.pack(&mut entry_attrvals).unwrap(); // size

    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap(); // status OK
    onc_xdr::pack_string("", &mut wire).unwrap(); // tag
    1u32.pack(&mut wire).unwrap(); // 1 op
    OP_READDIR.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // status OK
    wire.extend_from_slice(&[0u8; 8]); // cookieverf
    // Entry: value_follows=1, cookie=5, name="testfile"
    1u32.pack(&mut wire).unwrap(); // value_follows
    5u64.pack(&mut wire).unwrap(); // cookie
    onc_xdr::pack_string("testfile", &mut wire).unwrap();
    // fattr4: bitmap + attrvals opaque
    (entry_bitmap.len() as u32).pack(&mut wire).unwrap();
    for &w in &entry_bitmap {
        w.pack(&mut wire).unwrap();
    }
    pack_opaque(&entry_attrvals, &mut wire).unwrap();
    // End of list + eof
    0u32.pack(&mut wire).unwrap(); // value_follows=0
    1u32.pack(&mut wire).unwrap(); // eof=true

    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Readdir { entries, eof, .. } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, b"testfile");
            assert_eq!(entries[0].cookie, 5);
            assert!(*eof);
            let attrs = entries[0].attrs.as_ref().expect("entry should have attrs");
            assert_eq!(attrs.ftype, Some(NfsFtype4::Reg));
            assert_eq!(attrs.size, Some(2048));
            assert!(attrs.mode.is_none());
        },
        other => panic!("expected ResOpData::Readdir, got {other:?}"),
    }
}

#[test]
fn readdir_decode_without_attrs() {
    // READDIR entries with empty bitmap should have attrs=None.
    let mut wire = Vec::new();
    0u32.pack(&mut wire).unwrap();
    onc_xdr::pack_string("", &mut wire).unwrap();
    1u32.pack(&mut wire).unwrap();
    OP_READDIR.pack(&mut wire).unwrap();
    0u32.pack(&mut wire).unwrap();
    wire.extend_from_slice(&[0u8; 8]); // cookieverf
    // Entry with empty bitmap
    1u32.pack(&mut wire).unwrap(); // value_follows
    1u64.pack(&mut wire).unwrap(); // cookie
    onc_xdr::pack_string("noattrs", &mut wire).unwrap();
    0u32.pack(&mut wire).unwrap(); // bitmap count = 0
    0u32.pack(&mut wire).unwrap(); // attrvals len = 0
    0u32.pack(&mut wire).unwrap(); // value_follows=0
    1u32.pack(&mut wire).unwrap(); // eof

    let (res, _) = CompoundRes::unpack(&mut &wire[..]).unwrap();
    match &res.results[0].data {
        ResOpData::Readdir { entries, .. } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, b"noattrs");
            assert!(entries[0].attrs.is_none());
        },
        other => panic!("expected ResOpData::Readdir, got {other:?}"),
    }
}

#[test]
fn decode_fattr4_with_filehandle_skip() {
    // Verify that filehandle (opaque<>, word 0 bit 19) is consumed with
    // its padding and fileid (bit 20) is decoded after it.
    let bitmap = [(1u32 << 19) | (1 << 20)]; // filehandle + fileid
    let mut attrvals = Vec::new();
    // filehandle: opaque<> with 6-byte handle (padded to 8)
    let fh = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
    pack_opaque(&fh, &mut attrvals).unwrap();
    // fileid
    42u64.pack(&mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    assert_eq!(decoded.fileid, Some(42));
    assert!(decoded.ftype.is_none());
}

#[test]
fn decode_fattr4_acl_two_entries() {
    // Bitmap: word 0 bit 12 (acl) only.
    let bitmap = [1u32 << 12];
    let mut attrvals = Vec::new();
    // ACE count = 2
    2u32.pack(&mut attrvals).unwrap();
    // ACE 1: ALLOW, no flags, read mask, user "alice@example.com"
    0u32.pack(&mut attrvals).unwrap(); // ace_type = ALLOW
    0u32.pack(&mut attrvals).unwrap(); // flag = 0
    0x0004_1FFFu32.pack(&mut attrvals).unwrap(); // access_mask
    onc_xdr::pack_string("alice@example.com", &mut attrvals).unwrap();
    // ACE 2: DENY, identifier_group flag, write mask, "EVERYONE@"
    1u32.pack(&mut attrvals).unwrap(); // ace_type = DENY
    0x0040u32.pack(&mut attrvals).unwrap(); // flag = IDENTIFIER_GROUP
    0x0000_0002u32.pack(&mut attrvals).unwrap(); // access_mask = WRITE_DATA
    onc_xdr::pack_string("EVERYONE@", &mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    let acl = decoded.acl.expect("acl should be Some");
    assert_eq!(acl.len(), 2);
    assert_eq!(acl[0].ace_type, 0); // ALLOW
    assert_eq!(acl[0].who, "alice@example.com");
    assert_eq!(acl[0].access_mask, 0x0004_1FFF);
    assert_eq!(acl[1].ace_type, 1); // DENY
    assert_eq!(acl[1].flag, 0x0040);
    assert_eq!(acl[1].who, "EVERYONE@");
}

#[test]
fn decode_fattr4_acl_unblocks_fileid() {
    // Bitmap: word 0 bit 12 (acl) + bit 20 (fileid).
    // Before the fix, the decoder returned early at bit 12 and fileid was lost.
    let bitmap = [(1u32 << 12) | (1 << 20)];
    let mut attrvals = Vec::new();
    // ACL: 1 entry
    1u32.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap(); // ace_type
    0u32.pack(&mut attrvals).unwrap(); // flag
    0u32.pack(&mut attrvals).unwrap(); // access_mask
    onc_xdr::pack_string("root@localhost", &mut attrvals).unwrap();
    // Skip bits 13-18: not set in bitmap, so nothing to encode.
    // Skip bit 19 (filehandle): not set.
    // fileid (bit 20)
    12345u64.pack(&mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    assert!(decoded.acl.is_some());
    assert_eq!(decoded.acl.unwrap().len(), 1);
    assert_eq!(decoded.fileid, Some(12345));
}

#[test]
fn decode_fattr4_fs_locations() {
    // Bitmap: word 0 bit 24 (fs_locations) only.
    let bitmap = [1u32 << 24];
    let mut attrvals = Vec::new();
    // fs_root: pathname4 with 2 components
    2u32.pack(&mut attrvals).unwrap();
    onc_xdr::pack_string("export", &mut attrvals).unwrap();
    onc_xdr::pack_string("data", &mut attrvals).unwrap();
    // locations count = 1
    1u32.pack(&mut attrvals).unwrap();
    // location 0: 2 servers + rootpath with 1 component
    2u32.pack(&mut attrvals).unwrap(); // server count
    onc_xdr::pack_string("nfs1.example.com", &mut attrvals).unwrap();
    onc_xdr::pack_string("nfs2.example.com", &mut attrvals).unwrap();
    1u32.pack(&mut attrvals).unwrap(); // rootpath component count
    onc_xdr::pack_string("data", &mut attrvals).unwrap();

    let decoded = decode_fattr4(&bitmap, &attrvals);
    let fsloc = decoded.fs_locations.expect("fs_locations should be Some");
    assert_eq!(fsloc.fs_root.0, vec![b"export".to_vec(), b"data".to_vec()]);
    assert_eq!(fsloc.locations.len(), 1);
    assert_eq!(fsloc.locations[0].servers, vec!["nfs1.example.com", "nfs2.example.com"]);
    assert_eq!(fsloc.locations[0].rootpath.0, vec![b"data".to_vec()]);
}

#[test]
fn decode_fattr4_acl_and_fs_locations_together() {
    // Bitmap: word 0 bit 12 (acl) + bit 24 (fs_locations) + bit 20 (fileid).
    let bitmap = [(1u32 << 12) | (1 << 20) | (1 << 24)];
    let mut attrvals = Vec::new();
    // ACL: 0 entries (empty list)
    0u32.pack(&mut attrvals).unwrap();
    // bits 13-19 not set in bitmap
    // fileid (bit 20)
    999u64.pack(&mut attrvals).unwrap();
    // bits 21-23 not set
    // fs_locations (bit 24): empty
    0u32.pack(&mut attrvals).unwrap(); // fs_root: 0 components
    0u32.pack(&mut attrvals).unwrap(); // 0 locations

    let decoded = decode_fattr4(&bitmap, &attrvals);
    let acl = decoded.acl.expect("acl should be Some");
    assert!(acl.is_empty());
    assert_eq!(decoded.fileid, Some(999));
    let fsloc = decoded.fs_locations.expect("fs_locations should be Some");
    assert!(fsloc.fs_root.0.is_empty());
    assert!(fsloc.locations.is_empty());
}

// --- CompoundBuilder Phase 5 tests ---

#[test]
fn builder_chain_produces_correct_op_count() {
    let ops = CompoundBuilder::new().putrootfh().lookup("etc").getfh().getattr(AttrRequest::shell_attrs()).build();
    assert_eq!(ops.len(), 4);
    assert!(matches!(ops[0], ArgOp::Putrootfh));
    assert!(matches!(ops[1], ArgOp::Lookup(_)));
    assert!(matches!(ops[2], ArgOp::Getfh));
    assert!(matches!(ops[3], ArgOp::Getattr(_)));
}

#[test]
fn builder_access_creates_correct_argop() {
    let ops = CompoundBuilder::new().access(0x1F).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Access { access } => assert_eq!(*access, 0x1F),
        other => panic!("expected ArgOp::Access, got {other:?}"),
    }
}

#[test]
fn builder_create_with_dir_type() {
    let ops = CompoundBuilder::new().create(CreateType4::Dir, "subdir", Fattr4::default()).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Create { objtype, objname, .. } => {
            assert!(matches!(objtype, CreateType4::Dir));
            assert_eq!(objname, b"subdir");
        },
        other => panic!("expected ArgOp::Create, got {other:?}"),
    }
}

#[test]
fn builder_lock_with_new_lock_owner() {
    let locker = Locker4::NewLockOwner { open_seqid: 1, open_stateid: Stateid4::ANONYMOUS, lock_seqid: 0, lock_owner: LockOwner4 { clientid: 42, owner: b"test".to_vec() } };
    let ops = CompoundBuilder::new().lock(LockType4::WriteLt, false, 0, 1024, locker).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Lock { locktype, reclaim, offset, length, .. } => {
            assert_eq!(*locktype, LockType4::WriteLt);
            assert!(!reclaim);
            assert_eq!(*offset, 0);
            assert_eq!(*length, 1024);
        },
        other => panic!("expected ArgOp::Lock, got {other:?}"),
    }
}

#[test]
fn builder_open_with_claim_null() {
    let owner = OpenOwner4 { clientid: 100, owner: b"probe".to_vec() };
    let ops = CompoundBuilder::new().open(1, 1, 0, owner, OpenFlag4::NoCreate, OpenClaim4::Null(b"file.txt".to_vec())).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Open { seqid, share_access, share_deny, claim, .. } => {
            assert_eq!(*seqid, 1);
            assert_eq!(*share_access, 1);
            assert_eq!(*share_deny, 0);
            assert!(matches!(claim, OpenClaim4::Null(name) if name == b"file.txt"));
        },
        other => panic!("expected ArgOp::Open, got {other:?}"),
    }
}

#[test]
fn builder_write_with_file_sync() {
    let data = vec![0xCA, 0xFE, 0xBA, 0xBE];
    let ops = CompoundBuilder::new().write(Stateid4::ANONYMOUS, 4096, StableHow4::FileSync, data.clone()).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Write { stateid, offset, stable, data: d } => {
            assert_eq!(stateid, &Stateid4::ANONYMOUS);
            assert_eq!(*offset, 4096);
            assert_eq!(stable.as_u32(), 2, "FileSync wire value is 2");
            assert_eq!(d, &data);
        },
        other => panic!("expected ArgOp::Write, got {other:?}"),
    }
}

#[test]
fn builder_remove_creates_correct_argop() {
    let ops = CompoundBuilder::new().remove("old_file").build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Remove { target } => assert_eq!(target, b"old_file"),
        other => panic!("expected ArgOp::Remove, got {other:?}"),
    }
}

#[test]
fn builder_rename_creates_correct_argop() {
    let ops = CompoundBuilder::new().rename("src.txt", "dst.txt").build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Rename { oldname, newname } => {
            assert_eq!(oldname, b"src.txt");
            assert_eq!(newname, b"dst.txt");
        },
        other => panic!("expected ArgOp::Rename, got {other:?}"),
    }
}

#[test]
fn builder_close_converts_stateid() {
    let sid = Stateid4 { seqid: 5, other: [1; NFS4_OTHER_SIZE] };
    let ops = CompoundBuilder::new().close(2, sid).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Close { seqid, stateid } => {
            assert_eq!(*seqid, 2);
            assert_eq!(stateid, &sid);
        },
        other => panic!("expected ArgOp::Close, got {other:?}"),
    }
}

#[test]
fn builder_read_converts_stateid() {
    let ops = CompoundBuilder::new().read(Stateid4::READ_BYPASS, 0, 65536).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Read { stateid, offset, count } => {
            assert_eq!(stateid, &Stateid4::READ_BYPASS);
            assert_eq!(*offset, 0);
            assert_eq!(*count, 65536);
        },
        other => panic!("expected ArgOp::Read, got {other:?}"),
    }
}

#[test]
fn builder_no_arg_ops() {
    // Verify all no-argument builders produce the right variant.
    let ops = CompoundBuilder::new().lookupp().readlink().restorefh().savefh().illegal().build();
    assert_eq!(ops.len(), 5);
    assert!(matches!(ops[0], ArgOp::Lookupp));
    assert!(matches!(ops[1], ArgOp::Readlink));
    assert!(matches!(ops[2], ArgOp::Restorefh));
    assert!(matches!(ops[3], ArgOp::Savefh));
    assert!(matches!(ops[4], ArgOp::Illegal));
}

#[test]
fn builder_commit_creates_correct_argop() {
    let ops = CompoundBuilder::new().commit(512, 4096).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Commit { offset, count } => {
            assert_eq!(*offset, 512);
            assert_eq!(*count, 4096);
        },
        other => panic!("expected ArgOp::Commit, got {other:?}"),
    }
}

#[test]
fn builder_delegpurge_creates_correct_argop() {
    let ops = CompoundBuilder::new().delegpurge(999).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Delegpurge { clientid } => assert_eq!(*clientid, 999),
        other => panic!("expected ArgOp::Delegpurge, got {other:?}"),
    }
}

#[test]
fn builder_delegreturn_converts_stateid() {
    let sid = Stateid4 { seqid: 3, other: [0xAB; NFS4_OTHER_SIZE] };
    let ops = CompoundBuilder::new().delegreturn(sid).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Delegreturn { stateid } => assert_eq!(stateid, &sid),
        other => panic!("expected ArgOp::Delegreturn, got {other:?}"),
    }
}

#[test]
fn builder_link_creates_correct_argop() {
    let ops = CompoundBuilder::new().link("hardlink_name").build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Link { newname } => assert_eq!(newname, b"hardlink_name"),
        other => panic!("expected ArgOp::Link, got {other:?}"),
    }
}

#[test]
fn builder_lockt_creates_correct_argop() {
    let owner = LockOwner4 { clientid: 7, owner: b"lockt".to_vec() };
    let ops = CompoundBuilder::new().lockt(LockType4::ReadLt, 100, 200, owner).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Lockt { locktype, offset, length, owner: o } => {
            assert_eq!(*locktype, LockType4::ReadLt);
            assert_eq!(*offset, 100);
            assert_eq!(*length, 200);
            assert_eq!(o.clientid, 7);
        },
        other => panic!("expected ArgOp::Lockt, got {other:?}"),
    }
}

#[test]
fn builder_locku_creates_correct_argop() {
    let sid = Stateid4 { seqid: 1, other: [0x55; NFS4_OTHER_SIZE] };
    let ops = CompoundBuilder::new().locku(LockType4::WriteLt, 2, sid, 0, u64::MAX).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Locku { locktype, seqid, lock_stateid, offset, length } => {
            assert_eq!(*locktype, LockType4::WriteLt);
            assert_eq!(*seqid, 2);
            assert_eq!(*lock_stateid, sid);
            assert_eq!(*offset, 0);
            assert_eq!(*length, u64::MAX);
        },
        other => panic!("expected ArgOp::Locku, got {other:?}"),
    }
}

#[test]
fn builder_nverify_creates_correct_argop() {
    let attrs = Fattr4 { bitmap: AttrRequest::empty(), attrvals: vec![0x42] };
    let ops = CompoundBuilder::new().nverify(attrs).build();
    assert_eq!(ops.len(), 1);
    assert!(matches!(ops[0], ArgOp::Nverify { .. }));
}

#[test]
fn builder_verify_creates_correct_argop() {
    let attrs = Fattr4 { bitmap: AttrRequest::empty(), attrvals: vec![0x99] };
    let ops = CompoundBuilder::new().verify(attrs).build();
    assert_eq!(ops.len(), 1);
    assert!(matches!(ops[0], ArgOp::Verify { .. }));
}

#[test]
fn builder_openattr_creates_correct_argop() {
    let ops = CompoundBuilder::new().openattr(true).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Openattr { createdir } => assert!(*createdir),
        other => panic!("expected ArgOp::Openattr, got {other:?}"),
    }
}

#[test]
fn builder_open_confirm_converts_stateid() {
    let sid = Stateid4 { seqid: 10, other: [0xCC; NFS4_OTHER_SIZE] };
    let ops = CompoundBuilder::new().open_confirm(sid, 11).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::OpenConfirm { stateid, seqid } => {
            assert_eq!(stateid, &sid);
            assert_eq!(*seqid, 11);
        },
        other => panic!("expected ArgOp::OpenConfirm, got {other:?}"),
    }
}

#[test]
fn builder_open_downgrade_converts_stateid() {
    let sid = Stateid4 { seqid: 4, other: [0xDD; NFS4_OTHER_SIZE] };
    let ops = CompoundBuilder::new().open_downgrade(sid, 5, 1, 0).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::OpenDowngrade { stateid, seqid, share_access, share_deny } => {
            assert_eq!(stateid, &sid);
            assert_eq!(*seqid, 5);
            assert_eq!(*share_access, 1);
            assert_eq!(*share_deny, 0);
        },
        other => panic!("expected ArgOp::OpenDowngrade, got {other:?}"),
    }
}

#[test]
fn builder_readdir_creates_correct_argop() {
    let ops = CompoundBuilder::new().readdir(0, [0; 8], 4096, 65536, AttrRequest::empty()).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Readdir { cookie, cookieverf, dircount, maxcount, .. } => {
            assert_eq!(*cookie, 0);
            assert_eq!(*cookieverf, [0; 8]);
            assert_eq!(*dircount, 4096);
            assert_eq!(*maxcount, 65536);
        },
        other => panic!("expected ArgOp::Readdir, got {other:?}"),
    }
}

#[test]
fn builder_renew_creates_correct_argop() {
    let ops = CompoundBuilder::new().renew(0xDEAD_BEEF).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Renew { clientid } => assert_eq!(*clientid, 0xDEAD_BEEF),
        other => panic!("expected ArgOp::Renew, got {other:?}"),
    }
}

#[test]
fn builder_setattr_creates_correct_argop() {
    let sid = Stateid4::ANONYMOUS;
    let attrs = Fattr4::default();
    let ops = CompoundBuilder::new().setattr(sid, attrs).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::Setattr { stateid, .. } => assert_eq!(*stateid, Stateid4::ANONYMOUS),
        other => panic!("expected ArgOp::Setattr, got {other:?}"),
    }
}

#[test]
fn builder_setclientid_confirm_creates_correct_argop() {
    let verf = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let ops = CompoundBuilder::new().setclientid_confirm(42, verf).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::SetclientidConfirm { clientid, verifier } => {
            assert_eq!(*clientid, 42);
            assert_eq!(verifier, &verf);
        },
        other => panic!("expected ArgOp::SetclientidConfirm, got {other:?}"),
    }
}

#[test]
fn builder_release_lockowner_creates_correct_argop() {
    let owner = LockOwner4 { clientid: 88, owner: b"cleanup".to_vec() };
    let ops = CompoundBuilder::new().release_lockowner(owner).build();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        ArgOp::ReleaseLockowner { lock_owner } => {
            assert_eq!(lock_owner.clientid, 88);
            assert_eq!(lock_owner.owner, b"cleanup");
        },
        other => panic!("expected ArgOp::ReleaseLockowner, got {other:?}"),
    }
}

// --- Domain type tests ---

#[test]
fn nfs4_file_type_from_wire_mappings() {
    assert_eq!(Nfs4FileType::from(NfsFtype4::Reg), Nfs4FileType::Regular);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Dir), Nfs4FileType::Directory);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Lnk), Nfs4FileType::Symlink);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Blk), Nfs4FileType::BlockDev);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Chr), Nfs4FileType::CharDev);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Sock), Nfs4FileType::Socket);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Fifo), Nfs4FileType::Fifo);
    assert_eq!(Nfs4FileType::from(NfsFtype4::NamedAttr), Nfs4FileType::NamedAttr);
    assert_eq!(Nfs4FileType::from(NfsFtype4::AttrDir), Nfs4FileType::AttrDir);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Unknown(42)), Nfs4FileType::Unknown);
    assert_eq!(Nfs4FileType::from(NfsFtype4::Unknown(0)), Nfs4FileType::Unknown);
}

#[test]
fn nfs4_file_info_from_fattr4_decoded_preserves_all_fields() {
    let decoded = Fattr4Decoded {
        ftype: Some(NfsFtype4::Reg),
        size: Some(4096),
        mode: Some(0o644),
        owner: Some("root".to_owned()),
        owner_group: Some("wheel".to_owned()),
        numlinks: Some(3),
        fileid: Some(12345),
        fsid: Some((1, 2)),
        change: Some(99),
        time_access: Some((1000, 500)),
        time_modify: Some((2000, 600)),
        time_metadata: Some((3000, 700)),
        ..Fattr4Decoded::default()
    };
    let info = Nfs4FileInfo::from(decoded);
    assert_eq!(info.ftype, Some(Nfs4FileType::Regular));
    assert_eq!(info.size, Some(4096));
    assert_eq!(info.mode, Some(0o644));
    assert_eq!(info.owner.as_deref(), Some("root"));
    assert_eq!(info.owner_group.as_deref(), Some("wheel"));
    assert_eq!(info.numlinks, Some(3));
    assert_eq!(info.fileid, Some(12345));
    assert_eq!(info.fsid, Some((1, 2)));
    assert_eq!(info.change, Some(99));
    assert_eq!(info.time_access, Some((1000, 500)));
    assert_eq!(info.time_modify, Some((2000, 600)));
    assert_eq!(info.time_metadata, Some((3000, 700)));
}

#[test]
fn nfs4_file_info_from_empty_fattr4_decoded() {
    let info = Nfs4FileInfo::from(Fattr4Decoded::default());
    assert!(info.ftype.is_none());
    assert!(info.size.is_none());
    assert!(info.mode.is_none());
    assert!(info.owner.is_none());
    assert!(info.owner_group.is_none());
    assert!(info.numlinks.is_none());
    assert!(info.fileid.is_none());
    assert!(info.fsid.is_none());
    assert!(info.change.is_none());
    assert!(info.time_access.is_none());
    assert!(info.time_modify.is_none());
    assert!(info.time_metadata.is_none());
}

#[test]
fn nfs4_dir_entry_construction() {
    let entry = Nfs4DirEntry { name: "test.txt".to_owned(), raw_name: b"test.txt".to_vec(), cookie: 42, fh: Some(vec![0xDE, 0xAD]), info: Some(Nfs4FileInfo { ftype: Some(Nfs4FileType::Regular), size: Some(1024), ..Nfs4FileInfo::default() }), rdattr_error: None };
    assert_eq!(entry.name, "test.txt");
    assert_eq!(entry.cookie, 42);
    assert_eq!(entry.fh.as_deref(), Some(&[0xDE, 0xAD][..]));
    assert_eq!(entry.info.as_ref().unwrap().ftype, Some(Nfs4FileType::Regular));
    assert_eq!(entry.info.as_ref().unwrap().size, Some(1024));
    assert!(entry.rdattr_error.is_none());
}

#[test]
fn nfs4_dir_entry_without_optional_fields() {
    let entry = Nfs4DirEntry { name: "bare".to_owned(), raw_name: b"bare".to_vec(), cookie: 0, fh: None, info: None, rdattr_error: None };
    assert_eq!(entry.name, "bare");
    assert_eq!(entry.cookie, 0);
    assert!(entry.fh.is_none());
    assert!(entry.info.is_none());
    assert!(entry.rdattr_error.is_none());
}

/// maxread and maxwrite are attributes 30 and 31, both uint64.
#[test]
fn decode_fattr4_transfer_limits() {
    let ar = AttrRequest::transfer_limits();
    let mut attrvals = Vec::new();
    1_048_576u64.pack(&mut attrvals).unwrap();
    524_288u64.pack(&mut attrvals).unwrap();
    let decoded = decode_fattr4(&ar.words, &attrvals);
    assert_eq!(decoded.maxread, Some(1_048_576));
    assert_eq!(decoded.maxwrite, Some(524_288));
    assert!(!decoded.is_empty());
}

// --- Sequence-id bookkeeping (RFC 7530 sec. 9.1.7) ---

fn res_with(ops: &[(u32, u32)]) -> CompoundRes {
    let status = ops.last().map_or(0, |&(_, st)| st);
    CompoundRes { status, tag: String::new(), results: ops.iter().map(|&(op_code, status)| ResOp { op_code, status, data: ResOpData::None }).collect() }
}

#[test]
fn seqid_consumed_by_ok_and_ordinary_errors() {
    assert!(res_with(&[(OP_PUTFH, 0), (OP_OPEN, 0)]).seqid_consumed(1));
    // NFS4ERR_ACCESS still advances the sequence.
    assert!(res_with(&[(OP_PUTFH, 0), (OP_OPEN, 13)]).seqid_consumed(1));
}

#[test]
fn seqid_not_consumed_when_the_op_never_ran() {
    // PUTFH failed with NFS4ERR_STALE, so OPEN was never evaluated.
    assert!(!res_with(&[(OP_PUTFH, 70)]).seqid_consumed(1));
}

#[test]
fn seqid_not_consumed_by_the_listed_errors() {
    for status in [10022, 10023, 10025, 10026, 10036, 10018, 10020, 10019] {
        assert!(Nfs4Status::from_u32(status).leaves_seqid_unchanged(), "status {status}");
        assert!(!res_with(&[(OP_PUTFH, 0), (OP_CLOSE, status)]).seqid_consumed(1), "status {status}");
    }
}

// --- Absolute attribute numbers (RFC 7530 sec. 5.6) ---
//
// The tests above build their bitmap from `AttrRequest::shell_attrs()`, so
// a request and a decoder that agree with each other but not with the RFC
// pass them. These pin the bit positions to the attribute numbers.

/// Word 1 bits 19..=23 are time_delta (51), time_metadata (52),
/// time_modify (53), time_modify_set (54) and mounted_on_fileid (55).
#[test]
fn decode_fattr4_word1_time_bits_match_rfc_numbering() {
    let w1: u32 = (1 << 19) | (1 << 20) | (1 << 21) | (1 << 23);
    let mut attrvals = Vec::new();
    1i64.pack(&mut attrvals).unwrap(); // time_delta (51): 1 s granularity
    0u32.pack(&mut attrvals).unwrap();
    1_700_000_100i64.pack(&mut attrvals).unwrap(); // time_metadata (52)
    5u32.pack(&mut attrvals).unwrap();
    1_700_000_200i64.pack(&mut attrvals).unwrap(); // time_modify (53)
    6u32.pack(&mut attrvals).unwrap();
    77u64.pack(&mut attrvals).unwrap(); // mounted_on_fileid (55)
    7u32.pack(&mut attrvals).unwrap(); // trailing garbage must not be read as anything

    let decoded = decode_fattr4(&[0, w1], &attrvals);
    assert_eq!(decoded.time_metadata, Some((1_700_000_100, 5)), "ctime is attr 52, not time_delta");
    assert_eq!(decoded.time_modify, Some((1_700_000_200, 6)), "mtime is attr 53");
}

/// settime4 carries an nfstime4 only for SET_TO_CLIENT_TIME4.
#[test]
fn decode_fattr4_skips_settime4_by_discriminant() {
    let w1: u32 = (1 << 16) | (1 << 21) | (1 << 22);
    let mut attrvals = Vec::new();
    1u32.pack(&mut attrvals).unwrap(); // time_access_set: SET_TO_CLIENT_TIME4
    9i64.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap();
    1_700_000_200i64.pack(&mut attrvals).unwrap(); // time_modify
    0u32.pack(&mut attrvals).unwrap();
    0u32.pack(&mut attrvals).unwrap(); // time_modify_set: SET_TO_SERVER_TIME4, no time
    let decoded = decode_fattr4(&[0, w1], &attrvals);
    assert_eq!(decoded.time_modify, Some((1_700_000_200, 0)));
}

/// rawdev (attr 41) is a specdata4: the major, then the minor. What
/// follows it must still decode.
#[test]
fn decode_fattr4_reads_rawdev() {
    let w1: u32 = (1 << 9) | (1 << 21);
    let mut attrvals = Vec::new();
    1u32.pack(&mut attrvals).unwrap(); // specdata1: major
    3u32.pack(&mut attrvals).unwrap(); // specdata2: minor
    1_700_000_200i64.pack(&mut attrvals).unwrap(); // time_modify
    0u32.pack(&mut attrvals).unwrap();
    let decoded = decode_fattr4(&[0, w1], &attrvals);
    assert_eq!(decoded.rawdev, Some((1, 3)));
    assert_eq!(decoded.time_modify, Some((1_700_000_200, 0)));
    assert_eq!(Nfs4FileInfo::from(decoded).rawdev, Some((1, 3)));
}

/// Attribute 19 is the object's file handle, which READDIR asks for so a
/// listing needs no LOOKUP per entry.
#[test]
fn decode_fattr4_keeps_filehandle() {
    let w0: u32 = (1 << 19) | (1 << 20);
    let mut attrvals = Vec::new();
    pack_opaque(&[0xAB, 0xCD, 0xEF], &mut attrvals).unwrap();
    42u64.pack(&mut attrvals).unwrap(); // fileid, after the padded handle
    let decoded = decode_fattr4(&[w0], &attrvals);
    assert_eq!(decoded.filehandle.as_deref(), Some(&[0xAB, 0xCD, 0xEF][..]));
    assert_eq!(decoded.fileid, Some(42));
    assert!(!decoded.is_empty());
}

/// A READDIR entry whose only decoded attributes are space counters still
/// carries attributes; `is_empty` must not discard it.
#[test]
fn space_only_attrs_are_not_empty() {
    for decoded in [Fattr4Decoded { space_avail: Some(1), ..Default::default() }, Fattr4Decoded { space_free: Some(1), ..Default::default() }, Fattr4Decoded { space_total: Some(1), ..Default::default() }] {
        assert!(!decoded.is_empty());
    }
}

// --- Forged element counts must not size an allocation ---
//
// A count of u32::MAX words asks for 16 GiB up front. On a machine that
// cannot reserve that much the allocator aborts the process, so these
// decoders must cap the reservation and fail on the missing words instead.
// On a large machine the reservation succeeds lazily either way, which is
// why the assertion is only that decoding fails cleanly.

#[test]
fn getattr_forged_bitmap_count_fails_cleanly() {
    let wire = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01];
    assert!(decode_op_result_data(OP_GETATTR, &mut std::io::Cursor::new(&wire)).is_err());
}

#[test]
fn readdir_forged_entry_bitmap_count_fails_cleanly() {
    let mut wire = vec![0u8; 8]; // cookieverf
    wire.extend_from_slice(&1u32.to_be_bytes()); // value_follows
    wire.extend_from_slice(&7u64.to_be_bytes()); // cookie
    wire.extend_from_slice(&1u32.to_be_bytes()); // name length
    wire.extend_from_slice(&[b'a', 0, 0, 0]); // name + pad
    wire.extend_from_slice(&u32::MAX.to_be_bytes()); // forged bitmap count
    wire.extend_from_slice(&0u32.to_be_bytes()); // one word, then EOF
    assert!(decode_op_result_data(OP_READDIR, &mut std::io::Cursor::new(&wire)).is_err());
}

// -----------------------------------------------------------------------
// v4.1 response decoder tests
// -----------------------------------------------------------------------

#[test]
fn decode_create_session_response() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&[0xAA; 16]); // sessionid
    wire.extend_from_slice(&1u32.to_be_bytes()); // sequence
    wire.extend_from_slice(&0u32.to_be_bytes()); // flags
    // fore channel: headerpadsize, maxrequestsize, maxresponsesize,
    // maxresponsesize_cached, maxoperations, maxrequests, rdma_ird<1>
    for v in [0u32, 1_049_600, 1_049_600, 8192, 16, 64] {
        wire.extend_from_slice(&v.to_be_bytes());
    }
    wire.extend_from_slice(&0u32.to_be_bytes()); // rdma count=0
    // back channel (same layout)
    for v in [0u32, 4096, 4096, 4096, 2, 4] {
        wire.extend_from_slice(&v.to_be_bytes());
    }
    wire.extend_from_slice(&0u32.to_be_bytes()); // rdma count=0
    let (data, _) = decode_op_result_data(OP_CREATE_SESSION, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::CreateSession { sessionid, sequence, flags, fore_chan, back_chan } => {
            assert_eq!(sessionid, [0xAA; 16]);
            assert_eq!(sequence, 1);
            assert_eq!(flags, 0);
            assert_eq!(fore_chan.maxrequestsize, 1_049_600);
            assert_eq!(back_chan.maxrequestsize, 4096);
        },
        other => panic!("expected CreateSession, got {other:?}"),
    }
}

#[test]
fn decode_sequence_response() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&[0xBB; 16]); // sessionid
    wire.extend_from_slice(&5u32.to_be_bytes()); // sequenceid
    wire.extend_from_slice(&0u32.to_be_bytes()); // slotid
    wire.extend_from_slice(&7u32.to_be_bytes()); // highest_slotid
    wire.extend_from_slice(&7u32.to_be_bytes()); // target_highest_slotid
    wire.extend_from_slice(&0x0001u32.to_be_bytes()); // status_flags: CB_PATH_DOWN
    let (data, _) = decode_op_result_data(OP_SEQUENCE, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::Sequence { sessionid, sequenceid, slotid, highest_slotid, target_highest_slotid, status_flags } => {
            assert_eq!(sessionid, [0xBB; 16]);
            assert_eq!(sequenceid, 5);
            assert_eq!(slotid, 0);
            assert_eq!(highest_slotid, 7);
            assert_eq!(target_highest_slotid, 7);
            assert_eq!(status_flags, 1);
        },
        other => panic!("expected Sequence, got {other:?}"),
    }
}

#[test]
fn decode_test_stateid_response() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&2u32.to_be_bytes()); // count=2
    wire.extend_from_slice(&0u32.to_be_bytes()); // NFS4_OK
    wire.extend_from_slice(&10025u32.to_be_bytes()); // NFS4ERR_BAD_STATEID
    let (data, _) = decode_op_result_data(OP_TEST_STATEID, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::TestStateid { status_codes } => {
            assert_eq!(status_codes, vec![0, 10025]);
        },
        other => panic!("expected TestStateid, got {other:?}"),
    }
}

// -----------------------------------------------------------------------
// v4.2 response decoder tests
// -----------------------------------------------------------------------

#[test]
fn decode_seek_response() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&0u32.to_be_bytes()); // eof=false
    wire.extend_from_slice(&8192u64.to_be_bytes()); // offset
    let (data, _) = decode_op_result_data(OP_SEEK, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::SeekRes { eof, offset } => {
            assert!(!eof);
            assert_eq!(offset, 8192);
        },
        other => panic!("expected SeekRes, got {other:?}"),
    }
}

#[test]
fn decode_layoutcommit_no_new_size() {
    let wire = 0u32.to_be_bytes(); // has_newsize=false
    let (data, _) = decode_op_result_data(OP_LAYOUTCOMMIT, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::Layoutcommit { new_size } => assert!(new_size.is_none()),
        other => panic!("expected Layoutcommit, got {other:?}"),
    }
}

#[test]
fn decode_layoutreturn_with_stateid() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&1u32.to_be_bytes()); // has_stateid=true
    wire.extend_from_slice(&3u32.to_be_bytes()); // seqid=3
    wire.extend_from_slice(&[0xFF; 12]); // other
    let (data, _) = decode_op_result_data(OP_LAYOUTRETURN, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::Layoutreturn { stateid } => {
            let sid = stateid.unwrap();
            assert_eq!(sid.seqid, 3);
            assert_eq!(sid.other, [0xFF; 12]);
        },
        other => panic!("expected Layoutreturn, got {other:?}"),
    }
}

// -----------------------------------------------------------------------
// Status-only ops: verify they decode to None with zero bytes consumed
// -----------------------------------------------------------------------

#[test]
fn status_only_ops_decode_to_none() {
    let status_only_ops = [
        // v4.0
        OP_PUTPUBFH,
        OP_PUTROOTFH,
        OP_PUTFH,
        OP_LOOKUP,
        OP_LOOKUPP,
        OP_RESTOREFH,
        OP_SAVEFH,
        OP_DELEGPURGE,
        OP_DELEGRETURN,
        OP_OPENATTR,
        OP_RENEW,
        OP_NVERIFY,
        OP_VERIFY,
        OP_RELEASE_LOCKOWNER,
        OP_ILLEGAL,
        OP_LOCKT,
        OP_SETCLIENTID_CONFIRM,
        // v4.1
        OP_BACKCHANNEL_CTL,
        OP_DESTROY_SESSION,
        OP_FREE_STATEID,
        OP_DESTROY_CLIENTID,
        OP_RECLAIM_COMPLETE,
        // v4.2
        OP_ALLOCATE,
        OP_DEALLOCATE,
        OP_LAYOUTERROR,
        OP_LAYOUTSTATS,
        OP_OFFLOAD_CANCEL,
        OP_CLONE,
    ];
    for &op in &status_only_ops {
        let empty: &[u8] = &[];
        let (data, n) = decode_op_result_data(op, &mut std::io::Cursor::new(empty)).unwrap_or_else(|e| panic!("op {op}: decode failed: {e}"));
        assert!(matches!(data, ResOpData::None), "op {op}: expected None, got {data:?}");
        assert_eq!(n, 0, "op {op}: status-only should consume 0 bytes");
    }
}

#[test]
fn set_ssv_decoder() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&8u32.to_be_bytes()); // digest length=8
    wire.extend_from_slice(&[0xDD; 8]); // digest
    let (data, _) = decode_op_result_data(OP_SET_SSV, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::SetSsv { digest } => assert_eq!(digest, [0xDD; 8]),
        other => panic!("expected SetSsv, got {other:?}"),
    }
}

#[test]
fn io_advise_decoder() {
    let mut wire = Vec::new();
    wire.extend_from_slice(&1u32.to_be_bytes()); // bitmap count=1
    wire.extend_from_slice(&0x03u32.to_be_bytes()); // bits 0+1 set
    let (data, _) = decode_op_result_data(OP_IO_ADVISE, &mut std::io::Cursor::new(&wire)).unwrap();
    match data {
        ResOpData::IoAdvise { hints } => {
            assert_eq!(hints, vec![3]);
        },
        other => panic!("expected IoAdvise, got {other:?}"),
    }
}

// -----------------------------------------------------------------------
// Full encode→decode integration tests (multi-op COMPOUNDs)
// -----------------------------------------------------------------------

#[test]
fn netaddr4_validates_netid_and_address_family() {
    let v4: std::net::SocketAddr = "192.0.2.10:2049".parse().unwrap();
    let v6: std::net::SocketAddr = "[2001:db8::1]:2049".parse().unwrap();
    assert_eq!(Netaddr4::from_socket_addr_with_netid(v4, "rdma").to_socket_addr(), Some(v4));
    assert_eq!(Netaddr4::from_socket_addr_with_netid(v6, "rdma6").to_socket_addr(), Some(v6));
    // Mismatched netid/family or unknown netid returns None.
    assert_eq!(Netaddr4 { netid: "tcp".to_owned(), addr: "2001:db8::1.8.1".to_owned() }.to_socket_addr(), None);
    assert_eq!(Netaddr4 { netid: "tcp6".to_owned(), addr: "192.0.2.10.8.1".to_owned() }.to_socket_addr(), None);
    assert_eq!(Netaddr4 { netid: "unix".to_owned(), addr: "192.0.2.10.8.1".to_owned() }.to_socket_addr(), None);
}

#[test]
fn stateid4_special_constants_and_modular_seqid_order() {
    use std::cmp::Ordering;
    assert!(Stateid4::ANONYMOUS.is_anonymous() && Stateid4::ANONYMOUS.is_special());
    assert!(Stateid4::READ_BYPASS.is_read_bypass() && Stateid4::READ_BYPASS.is_special());
    assert!(Stateid4::CURRENT.is_current() && Stateid4::CURRENT.is_special());
    assert_eq!(Stateid4::INVALID.seqid, u32::MAX);
    assert_eq!(Stateid4::next_seqid(u32::MAX), 1);
    assert_eq!(Stateid4::cmp_seqid(1, u32::MAX), Ordering::Greater);
    assert_eq!(Stateid4::cmp_seqid(u32::MAX, 1), Ordering::Less);
    assert_eq!(Stateid4::cmp_seqid(5, 5), Ordering::Equal);
    let sid = Stateid4 { seqid: 7, other: [3; 12] };
    assert!(!sid.is_special());
    assert_eq!(sid.with_zero_seqid(), Stateid4 { seqid: 0, other: [3; 12] });
}

#[test]
fn fs4_locations_seclabel_secinfo_status_and_state_protect_helpers() {
    let locs = Fs4Locations { fs_root: Fs4Pathname(vec![b"export".to_vec(), b"data".to_vec()]), locations: vec![Fs4Location { servers: vec!["192.0.2.10:2049".to_owned(), String::new()], rootpath: Fs4Pathname(vec![b"vol1".to_vec()]) }] };
    assert_eq!(locs.translate_path(&["export", "data", "sub", "file"], &locs.locations[0]), Some(vec![b"vol1".to_vec(), b"sub".to_vec(), b"file".to_vec()]));
    assert_eq!(locs.translate_path(&["other"], &locs.locations[0]), None);
    assert_eq!(Fs4Locations::resolved_servers(&locs.locations[0], "current.example"), ["192.0.2.10:2049", "current.example"]);

    // SecLabel4 Pack/Unpack and as_str.
    let label = SecLabel4 { lfs: 1, pi: 2, label: b"system_u:object_r:nfs_t:s0".to_vec() };
    assert_eq!(label.as_str(), Some("system_u:object_r:nfs_t:s0"));
    let mut buf = Vec::new();
    let _ = label.pack(&mut buf).unwrap();
    assert_eq!(SecLabel4::unpack(&mut buf.as_slice()).unwrap().0, label);

    // SecInfoEntry krb5/krb5i/krb5p predicates.
    let krb = |svc| SecInfoEntry { flavor: RPCSEC_GSS, gss_oid: Some(KRB5_MECH_OID.to_vec()), gss_qop: Some(0), gss_service: Some(svc) };
    assert!(krb(RPC_GSS_SVC_NONE).is_krb5());
    assert!(krb(RPC_GSS_SVC_INTEGRITY).is_krb5i());
    assert!(krb(RPC_GSS_SVC_PRIVACY).is_krb5p());

    // Nfs4Status updated classification predicates and Pack/Unpack.
    assert!(Nfs4Status::DelegRevoked.is_stateid_error());
    assert!(Nfs4Status::CompleteAlready.is_grace_error());
    assert!(Nfs4Status::Moved.is_migration_error() && Nfs4Status::LeaseMoved.is_migration_error());
    assert!(Nfs4Status::BadLabel.is_label_error() && Nfs4Status::WrongLfs.is_label_error());
    assert!(Nfs4Status::NoXattr.is_xattr_error() && Nfs4Status::Xattr2Big.is_xattr_error());
    let mut sbuf = Vec::new();
    let _ = Nfs4Status::NoXattr.pack(&mut sbuf).unwrap();
    assert_eq!(Nfs4Status::unpack(&mut sbuf.as_slice()).unwrap().0, Nfs4Status::NoXattr);

    // StateProtectOps4 helpers.
    let ops = crate::wire_v41::StateProtectOps4::recommended();
    assert!(ops.enforces(OP_EXCHANGE_ID) && ops.enforces(OP_CREATE_SESSION) && ops.enforces(OP_DESTROY_SESSION));
    assert!(!ops.enforces(OP_GETATTR));

    // ArgOp::min_minor_version inspects v4.2 args, removed_in_v42, and is_non_idempotent.
    assert_eq!(ArgOp::Access { access: ACCESS4_XAREAD }.min_minor_version(), 2);
    assert_eq!(ArgOp::Getattr(AttrRequest::of(&[crate::attr::FATTR4_MODE_UMASK])).min_minor_version(), 2);
    assert_eq!(ArgOp::Getattr(AttrRequest::of(&[crate::attr::FATTR4_SUPPATTR_EXCLCREAT])).min_minor_version(), 1);
    assert!(ArgOp::Getdevicelist { layout_type: crate::wire_v41::LayoutType4::NfsV41Files, maxdevices: 1, cookie: 0, cookieverf: [0; 8] }.removed_in_v42());
    assert!(ArgOp::Allocate { stateid: Stateid4::ANONYMOUS, offset: 0, length: 4096 }.is_non_idempotent());
    assert!(ArgOp::Clone { src_stateid: Stateid4::ANONYMOUS, dst_stateid: Stateid4::ANONYMOUS, src_offset: 0, dst_offset: 0, count: 0 }.is_non_idempotent());
}

#[test]
fn fattr4_decoded_accessors_and_is_empty_with_undecoded_from() {
    // OpenArguments4 support predicates (RFC 9754).
    let oa = crate::attr::OpenArguments4 {
        share_access: vec![1 << crate::attr::OPEN_ARGS_SHARE_ACCESS_READ],
        share_deny: vec![1 << crate::attr::OPEN_ARGS_SHARE_DENY_NONE],
        share_access_want: vec![(1 << crate::attr::OPEN_ARGS_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS) | (1 << crate::attr::OPEN_ARGS_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION)],
        open_claim: vec![1 << crate::attr::OPEN_ARGS_OPEN_CLAIM_NULL],
        create_mode: vec![1 << crate::attr::OPEN_ARGS_CREATE_MODE_GUARDED],
    };
    assert!(oa.supports_share_access(crate::attr::OPEN_ARGS_SHARE_ACCESS_READ));
    assert!(oa.supports_deleg_timestamps() && oa.supports_open_xor_delegation());
    assert!(oa.supports_claim(crate::attr::OPEN_ARGS_OPEN_CLAIM_NULL) && oa.supports_create_mode(crate::attr::OPEN_ARGS_CREATE_MODE_GUARDED));

    // Fattr4Decoded::is_empty() returns false when undecoded_from is Some.
    let mut d = Fattr4Decoded::default();
    assert!(d.is_empty());
    d.undecoded_from = Some(99);
    assert!(!d.is_empty());

    // Fattr4Decoded accessors for attributes stored in `other`.
    let raw = Fattr4::from_attrs([crate::attr::Attr4::RdattrError(Nfs4Status::Moved.as_u32()), crate::attr::Attr4::MountedOnFileid(12345), crate::attr::Attr4::NamedAttr(true), crate::attr::Attr4::XattrSupport(true), crate::attr::Attr4::OpenArguments(oa.clone())]).unwrap();
    let dec = decode_fattr4(&raw.bitmap.words, &raw.attrvals);
    assert_eq!(dec.rdattr_error(), Some(Nfs4Status::Moved));
    assert_eq!(dec.mounted_on_fileid(), Some(12345));
    assert_eq!(dec.named_attr(), Some(true));
    assert_eq!(dec.xattr_support(), Some(true));
    assert_eq!(dec.open_arguments(), Some(&oa));
}
