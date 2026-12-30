//! Every file attribute, 0 through 86, against the RFC XDR.
//!
//! The oracle generates a value of each `fattr4_<name>` type. The crate must
//! decode it as the attribute with that number, consuming it exactly, and
//! encode it back to the same bytes. Attributes with more than one field are
//! also compared field by field, since a round trip alone cannot tell two
//! swapped fields of the same type apart.

use nfs_v4::attr::{Attr4, Fattr4Decoded, SetTime4};
use nfs_v4::wire::{AttrRequest, Fattr4, NfsTime4};
use nfs_v4::wire_v41::LayoutType4;

use crate::oracle::{Vector, spec};

/// The oracle's value for attribute `number`, and the crate's decoding of it.
fn attr(number: u32, choices: &[(&str, &str)]) -> (Vector, Attr4) {
    let konst = Attr4::name(number).unwrap_or_else(|| panic!("attribute {number} has no name"));
    assert_eq!(spec().constant(konst), i128::from(number), "{konst}");
    let v = spec().generate(&konst.to_lowercase(), choices);
    let fattr = Fattr4 { bitmap: AttrRequest::of(&[number]), attrvals: v.bytes.clone() };
    let mut attrs = fattr.attrs().unwrap_or_else(|e| panic!("{konst}: {e}"));
    assert_eq!(attrs.len(), 1, "{konst}");
    let decoded = attrs.remove(0);
    assert_eq!(decoded.number(), number, "{konst}");

    // And back: the encoder must produce the oracle's bytes.
    let encoded = Fattr4::from_attrs([decoded.clone()]).unwrap();
    assert_eq!(encoded.bitmap.numbers().collect::<Vec<_>>(), [number]);
    v.assert_encoding(&encoded.attrvals);
    (v, decoded)
}

fn time(v: &Vector, path: &str) -> NfsTime4 {
    let at = |f: &str| if path.is_empty() { f.to_owned() } else { format!("{path}.{f}") };
    NfsTime4 { seconds: v.i64(&at("seconds")), nseconds: v.u32(&at("nseconds")) }
}

/// Every attribute number round-trips through the crate unchanged, and the
/// numbers and names are the RFCs'.
#[test]
fn every_attribute_round_trips_against_the_rfc_types() {
    for number in 0..=86 {
        let (v, _) = attr(number, &[]);
        // Field-level checks for the structured ones are below.
        v.skip("");
        v.finish();
    }
    assert!(Attr4::name(87).is_none());
}

/// The single-value attributes, each checked against its one leaf.
#[test]
fn scalar_attributes() {
    macro_rules! scalars {
        ($($variant:ident => $read:ident),+ $(,)?) => {
            for number in 0..=86u32 {
                let (v, a) = attr(number, &[]);
                match a {
                    $( Attr4::$variant(got) => {
                        assert_eq!(got, v.$read(""), "attribute {number}");
                        v.finish();
                    }, )+
                    _ => {},
                }
            }
        };
    }
    scalars! {
        SupportedAttrs => words, FhExpireType => u32, Change => u64, Size => u64, LinkSupport => bool, SymlinkSupport => bool, NamedAttr => bool, UniqueHandles => bool,
        LeaseTime => u32, RdattrError => u32, Aclsupport => u32, Archive => bool, Cansettime => bool, CaseInsensitive => bool, CasePreserving => bool, ChownRestricted => bool,
        Filehandle => bytes, Fileid => u64, FilesAvail => u64, FilesFree => u64, FilesTotal => u64, Hidden => bool, Homogeneous => bool, Maxfilesize => u64, Maxlink => u32,
        Maxname => u32, Maxread => u64, Maxwrite => u64, Mimetype => string, Mode => u32, NoTrunc => bool, Numlinks => u32, Owner => string, OwnerGroup => string,
        QuotaAvailHard => u64, QuotaAvailSoft => u64, QuotaUsed => u64, SpaceAvail => u64, SpaceFree => u64, SpaceTotal => u64, SpaceUsed => u64, System => bool,
        MountedOnFileid => u64, LayoutBlksize => u32, LayoutAlignment => u32, RetentionHold => u64, SuppattrExclcreat => words, FsCharsetCap => u32, CloneBlksize => u32,
        SpaceFreed => u64, XattrSupport => bool, Offline => bool,
    }
}

#[test]
fn enumerated_attributes() {
    let (v, a) = attr(1, &[]);
    let Attr4::Type(t) = a else { panic!("{a:?}") };
    assert_eq!(t.as_u32(), v.u32(""));
    v.finish();

    let (v, a) = attr(79, &[]);
    let Attr4::ChangeAttrType(t) = a else { panic!("{a:?}") };
    assert_eq!(t.as_u32(), v.u32(""));
    v.finish();

    for number in [62, 64] {
        let (v, a) = attr(number, &[(".#", "3")]);
        let (Attr4::FsLayoutTypes(types) | Attr4::LayoutTypes(types)) = a else { panic!("{a:?}") };
        assert_eq!(types.iter().map(|t| t.as_u32()).collect::<Vec<_>>(), v.words(""));
        v.finish();
    }
}

#[test]
fn times() {
    for number in [47, 49, 50, 51, 52, 53, 56, 57, 84, 85] {
        let (v, a) = attr(number, &[]);
        let (Attr4::TimeAccess(t) | Attr4::TimeBackup(t) | Attr4::TimeCreate(t) | Attr4::TimeDelta(t) | Attr4::TimeMetadata(t) | Attr4::TimeModify(t) | Attr4::DirNotifDelay(t) | Attr4::DirentNotifDelay(t) | Attr4::TimeDelegAccess(t) | Attr4::TimeDelegModify(t)) = a else { panic!("{a:?}") };
        assert_eq!(t, time(&v, ""), "attribute {number}");
        v.finish();
    }
    for number in [48, 54] {
        for how in ["SET_TO_SERVER_TIME4", "SET_TO_CLIENT_TIME4"] {
            let (v, a) = attr(number, &[("set_it", how)]);
            let (Attr4::TimeAccessSet(s) | Attr4::TimeModifySet(s)) = a else { panic!("{a:?}") };
            match v.u32("set_it") {
                0 => assert_eq!(s, SetTime4::ServerTime),
                1 => assert_eq!(s, SetTime4::ClientTime(time(&v, "time"))),
                other => panic!("time_how4 {other}"),
            }
            v.finish();
        }
    }
}

#[test]
fn pairs() {
    let (v, a) = attr(8, &[]);
    let Attr4::Fsid(f) = a else { panic!("{a:?}") };
    assert_eq!((f.major, f.minor), (v.u64("major"), v.u64("minor")));
    v.finish();

    let (v, a) = attr(41, &[]);
    let Attr4::Rawdev(d) = a else { panic!("{a:?}") };
    assert_eq!((d.specdata1, d.specdata2), (v.u32("specdata1"), v.u32("specdata2")));
    v.finish();

    let (v, a) = attr(60, &[]);
    let Attr4::ChangePolicy(p) = a else { panic!("{a:?}") };
    assert_eq!((p.major, p.minor), (v.u64("cp_major"), v.u64("cp_minor")));
    v.finish();

    let (v, a) = attr(74, &[]);
    let Attr4::ModeSetMasked(m) = a else { panic!("{a:?}") };
    assert_eq!((m.value_to_set, m.mask_bits), (v.u32("mm_value_to_set"), v.u32("mm_mask_bits")));
    v.finish();

    let (v, a) = attr(81, &[]);
    let Attr4::ModeUmask(m) = a else { panic!("{a:?}") };
    assert_eq!((m.mode, m.umask), (v.u32("mu_mode"), v.u32("mu_umask")));
    v.finish();
}

fn check_aces(v: &Vector, path: &str, aces: &[nfs_v4::wire::NfsAce4]) {
    let len = if path.is_empty() { v.len("") } else { v.len(path) };
    assert_eq!(aces.len(), len);
    for (i, ace) in aces.iter().enumerate() {
        let p = format!("{path}[{i}]");
        assert_eq!(ace.ace_type, v.u32(&format!("{p}.type")));
        assert_eq!(ace.flag, v.u32(&format!("{p}.flag")));
        assert_eq!(ace.access_mask, v.u32(&format!("{p}.access_mask")));
        assert_eq!(ace.who, v.string(&format!("{p}.who")));
    }
}

#[test]
fn access_control_lists() {
    let (v, a) = attr(12, &[(".#", "3")]);
    let Attr4::Acl(aces) = a else { panic!("{a:?}") };
    check_aces(&v, "", &aces);
    v.finish();

    for number in [58, 59] {
        let (v, a) = attr(number, &[]);
        let (Attr4::Dacl(acl) | Attr4::Sacl(acl)) = a else { panic!("{a:?}") };
        assert_eq!(acl.flag, v.u32("na41_flag"));
        check_aces(&v, "na41_aces", &acl.aces);
        v.finish();
    }
}

/// A `pathname4`: its components are names, so bytes.
fn pathname(v: &Vector, path: &str) -> Vec<Vec<u8>> {
    (0..v.len(path)).map(|i| v.bytes(&format!("{path}[{i}]"))).collect()
}

/// The server names of an `fs_location4`: text.
fn servers(v: &Vector, path: &str) -> Vec<String> {
    (0..v.len(path)).map(|i| v.string(&format!("{path}[{i}]"))).collect()
}

#[test]
fn locations() {
    let (v, a) = attr(24, &[]);
    let Attr4::FsLocations(l) = a else { panic!("{a:?}") };
    assert_eq!(l.fs_root.0, pathname(&v, "fs_root"));
    assert_eq!(l.locations.len(), v.len("locations"));
    for (i, loc) in l.locations.iter().enumerate() {
        assert_eq!(loc.servers, servers(&v, &format!("locations[{i}].server")));
        assert_eq!(loc.rootpath.0, pathname(&v, &format!("locations[{i}].rootpath")));
    }
    v.finish();

    // A path is made of names (`pathname4` is `component4<>`), and a name
    // need not be UTF-8 (RFC 7530 sec. 12.8): the component decodes to its
    // bytes, and `attr` has already required the same bytes back.
    let (v, a) = attr(24, &[("fs_root.#", "2"), ("fs_root[1]", "hex:636166e9ff"), ("locations.#", "0")]);
    let Attr4::FsLocations(l) = a else { panic!("{a:?}") };
    assert_eq!(l.fs_root.0, pathname(&v, "fs_root"));
    assert_eq!(l.fs_root.0[1], b"caf\xe9\xff");
    assert_eq!((l.locations.len(), v.len("locations")), (0, 0));
    v.finish();

    let (v, a) = attr(67, &[]);
    let Attr4::FsLocationsInfo(info) = a else { panic!("{a:?}") };
    assert_eq!(info.flags, v.u32("fli_flags"));
    assert_eq!(info.valid_for, v.u32("fli_valid_for") as i32);
    assert_eq!(info.fs_root.0, pathname(&v, "fli_fs_root"));
    assert_eq!(info.items.len(), v.len("fli_items"));
    for (i, item) in info.items.iter().enumerate() {
        let p = format!("fli_items[{i}]");
        assert_eq!(item.rootpath.0, pathname(&v, &format!("{p}.fli_rootpath")));
        assert_eq!(item.entries.len(), v.len(&format!("{p}.fli_entries")));
        for (j, server) in item.entries.iter().enumerate() {
            let s = format!("{p}.fli_entries[{j}]");
            assert_eq!(server.currency, v.u32(&format!("{s}.fls_currency")) as i32);
            assert_eq!(server.info, v.bytes(&format!("{s}.fls_info")));
            assert_eq!(server.server, v.string(&format!("{s}.fls_server")));
        }
    }
    v.finish();

    let (v, a) = attr(61, &[]);
    let Attr4::FsStatus(s) = a else { panic!("{a:?}") };
    assert_eq!(s.absent, v.bool("fss_absent"));
    assert_eq!(s.status_type, v.u32("fss_type"));
    assert_eq!(s.source, v.string("fss_source"));
    assert_eq!(s.current, v.string("fss_current"));
    assert_eq!(s.age, v.u32("fss_age") as i32);
    assert_eq!(s.version, time(&v, "fss_version"));
    v.finish();
}

#[test]
fn layout_attributes() {
    let (v, a) = attr(63, &[]);
    let Attr4::LayoutHint(h) = a else { panic!("{a:?}") };
    assert_eq!(h.layout_type, LayoutType4::from_u32(v.u32("loh_type")));
    assert_eq!(h.body, v.bytes("loh_body"));
    v.finish();

    // Two layout types, each with two thresholds: the hint list is the two
    // length4 values back to back.
    let hints = "hex:00000000000010000000000000002000";
    let (v, a) = attr(68, &[("mth_hints[0].thi_hintset.#", "1"), ("mth_hints[0].thi_hintset[0]", "=0x5"), ("mth_hints[0].thi_hintlist", hints), ("mth_hints[1].thi_hintset.#", "1"), ("mth_hints[1].thi_hintset[0]", "=0xa"), ("mth_hints[1].thi_hintlist", hints)]);
    let Attr4::Mdsthreshold(items) = a else { panic!("{a:?}") };
    assert_eq!(items.len(), v.len("mth_hints"));
    for (i, item) in items.iter().enumerate() {
        let p = format!("mth_hints[{i}]");
        assert_eq!(item.layout_type, LayoutType4::from_u32(v.u32(&format!("{p}.thi_layout_type"))));
        assert_eq!(item.hintset, v.words(&format!("{p}.thi_hintset")));
        assert_eq!(item.hintlist, v.bytes(&format!("{p}.thi_hintlist")));
    }
    // TH4_READ_SIZE (0) and TH4_READ_IOSIZE (2), then TH4_WRITE_SIZE (1) and
    // TH4_WRITE_IOSIZE (3).
    let first = items[0].thresholds().unwrap();
    assert_eq!((first.read_size, first.write_size, first.read_iosize, first.write_iosize), (Some(0x1000), None, Some(0x2000), None));
    let second = items[1].thresholds().unwrap();
    assert_eq!((second.read_size, second.write_size, second.read_iosize, second.write_iosize), (None, Some(0x1000), None, Some(0x2000)));
    v.finish();
}

#[test]
fn retention() {
    for number in [69, 71] {
        for count in ["0", "1"] {
            let (v, a) = attr(number, &[("rg_begin_time.#", count)]);
            let (Attr4::RetentionGet(r) | Attr4::RetentevtGet(r)) = a else { panic!("{a:?}") };
            assert_eq!(r.duration, v.u64("rg_duration"));
            let want = (v.len("rg_begin_time") == 1).then(|| time(&v, "rg_begin_time[0]"));
            assert_eq!(r.begin_time, want);
            v.finish();
        }
    }
    for number in [70, 72] {
        for count in ["0", "1"] {
            let (v, a) = attr(number, &[("rs_duration.#", count)]);
            let (Attr4::RetentionSet(r) | Attr4::RetentevtSet(r)) = a else { panic!("{a:?}") };
            assert_eq!(r.enable, v.bool("rs_enable"));
            assert_eq!(r.duration, (v.len("rs_duration") == 1).then(|| v.u64("rs_duration[0]")));
            v.finish();
        }
    }
}

#[test]
fn security_label_and_open_arguments() {
    let (v, a) = attr(80, &[]);
    let Attr4::SecLabel(l) = a else { panic!("{a:?}") };
    assert_eq!(l.lfs, v.u32("slai_lfs.lfs_lfs"));
    assert_eq!(l.pi, v.u32("slai_lfs.lfs_pi"));
    assert_eq!(l.label, v.bytes("slai_data"));
    v.finish();

    let (v, a) = attr(86, &[]);
    let Attr4::OpenArguments(o) = a else { panic!("{a:?}") };
    assert_eq!(o.share_access, v.words("oa_share_access"));
    assert_eq!(o.share_deny, v.words("oa_share_deny"));
    assert_eq!(o.share_access_want, v.words("oa_share_access_want"));
    assert_eq!(o.open_claim, v.words("oa_open_claim"));
    assert_eq!(o.create_mode, v.words("oa_create_mode"));
    v.finish();
}

/// All 87 attributes in one fattr4, in number order, as a server answering a
/// GETATTR for everything would send them.
#[test]
fn a_full_attribute_set_decodes_in_order() {
    let mut vals = Vec::new();
    let mut expected = Vec::new();
    for number in 0..=86 {
        let (v, a) = attr(number, &[]);
        vals.extend_from_slice(&v.bytes);
        expected.push(a);
    }
    let all: Vec<u32> = (0..=86).collect();
    let fattr = Fattr4 { bitmap: AttrRequest::of(&all), attrvals: vals };
    assert_eq!(fattr.attrs().unwrap(), expected);
    assert_eq!(Fattr4::from_attrs(expected).unwrap(), fattr);

    let lenient = Fattr4Decoded::from_fattr(&fattr);
    assert_eq!(lenient.undecoded_from, None);
    assert!(lenient.size.is_some() && lenient.sec_label.is_some() && lenient.other_attr(86).is_some());
}
