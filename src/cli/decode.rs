//! `nfswolf decode` -- offline NFS file handle decoder.
//!
//! Takes a hex-encoded handle and prints every field decoded to human-readable
//! format. No network access, no server needed. Works with handles from any
//! NFS version (v2/v3/v4) or any source (MOUNT, escape, GETFH, pcap).

use clap::Args;
use colored::Colorize as _;

use crate::engine::file_handle::FileHandleAnalyzer;
use crate::proto::nfs3::types::FileHandle;

#[derive(Debug, Args)]
pub(crate) struct DecodeArgs {
    /// Hex-encoded file handle (e.g., 010007020300240000000000...)
    pub handle: String,
}

pub(crate) fn run(args: &DecodeArgs) -> anyhow::Result<()> {
    let bytes = nfs_v3::decode_hex(&args.handle).map_err(|e| anyhow::anyhow!("invalid handle: {e}"))?;
    anyhow::ensure!(bytes.len() >= 4, "handle must be at least 4 bytes (8 hex chars)");
    // Echo the handle back in canonical form, not as typed.
    let hex = FileHandle::from_bytes(&bytes).to_hex();

    println!();
    println!("  {} {} bytes", "Handle:".bold(), bytes.len());
    println!("  {}", hex.cyan());
    println!();

    // OS fingerprint first -- determines how we decode the rest.
    let fh = FileHandle::from_bytes(&bytes);
    let os = FileHandleAnalyzer::fingerprint_os(&fh);

    // AWS Storage Gateway S3 File Gateway: custom format, not knfsd.
    if os == crate::engine::file_handle::OsGuess::AwsStorageGateway {
        decode_aws_file_gateway(&bytes);
        return Ok(());
    }

    // NetApp ONTAP (WAFL): 44-byte handles, completely different from knfsd.
    if os == crate::engine::file_handle::OsGuess::NetAppOntap {
        decode_netapp_ontap(&bytes);
        return Ok(());
    }

    // Amazon EFS: 128-byte opaque handles.
    if os == crate::engine::file_handle::OsGuess::AmazonEfs {
        decode_amazon_efs(&bytes);
        return Ok(());
    }

    // Windows NFS (Services for NFS / nfssvr.sys): 32-byte (v3) or 28-byte (v4.1).
    if os == crate::engine::file_handle::OsGuess::Windows {
        decode_windows_nfs(&bytes);
        return Ok(());
    }

    // Header (bytes 0-3)
    let version = bytes.first().copied().unwrap_or(0);
    let auth_type = bytes.get(1).copied().unwrap_or(0);
    let fsid_type = bytes.get(2).copied().unwrap_or(0);
    let fileid_type = bytes.get(3).copied().unwrap_or(0);

    println!("  {}", "Header".bold().underline());
    println!("    byte 0  version      = {} {}", version, if version == 1 { "(Linux knfsd)".dimmed() } else { "(unknown)".dimmed() });
    println!("    byte 1  auth_type    = {} {}", auth_type, "(deprecated, always 0)".dimmed());
    println!("    byte 2  fsid_type    = {} {}", fsid_type, format!("({})", fsid_type_name(fsid_type)).dimmed());
    println!("    byte 3  fileid_type  = 0x{:02x} {}", fileid_type, format!("({})", fileid_type_name(fileid_type)).dimmed());
    println!();

    // fsid section
    let fsid_size = fsid_data_size(fsid_type);
    let fsid_end = 4 + fsid_size;
    if let Some(fsid_data) = bytes.get(4..fsid_end) {
        println!("  {}", "Filesystem ID (fsid)".bold().underline());
        decode_fsid(fsid_type, fsid_data);
        // ZFS hint: if the UUID's high 8 bytes are zero, it's a ZFS 64-bit GUID.
        if (fsid_type == 6 || fsid_type == 5) && fsid_data.len() >= 16 {
            let low_nonzero = fsid_data.get(..8).is_some_and(|s| s.iter().any(|&b| b != 0));
            let high_zero = fsid_data.get(8..16).is_some_and(|s| s.iter().all(|&b| b == 0));
            if low_nonzero && high_zero {
                let guid = fsid_data.get(..8).and_then(|s| s.try_into().ok()).map_or(0u64, u64::from_le_bytes);
                println!("    {}  ZFS dataset GUID = 0x{:016x}", "(note)".dimmed(), guid);
            }
        }
        println!();
    }

    // fileid section
    let fs = FileHandleAnalyzer::fingerprint_fs(&fh);
    if bytes.len() > fsid_end && fileid_type != 0 {
        let fileid_data = bytes.get(fsid_end..).unwrap_or(&[]);
        println!("  {}", "File ID (fileid)".bold().underline());
        // ZFS uses zfid_short_t: zf_len(u16 LE) + zf_object[6](LE) + zf_gen[4](LE).
        // This is encoded inside FILEID_INO32_GEN (0x01) but the byte layout is NOT
        // a plain u32 inode + u32 gen.  Decode it properly when we know it's ZFS.
        if fs == crate::engine::file_handle::FsType::Zfs && fileid_type == 0x01 && fileid_data.len() >= 12 {
            decode_zfs_fileid(fileid_data);
        } else {
            decode_fileid(fileid_type, fileid_data);
        }
        println!();
    } else if fileid_type == 0 {
        println!("  {}", "File ID (fileid)".bold().underline());
        println!("    (FILEID_ROOT -- this is the export/mount root, no inode data)");
        println!();
    }

    // OS and FS fingerprint
    println!("  {}", "Fingerprint".bold().underline());
    println!("    OS:         {os:?}");
    println!("    Filesystem: {fs:?}");

    // Security assessment
    println!();
    println!("  {}", "Assessment".bold().underline());
    print_assessment(fsid_type, fileid_type, &bytes, fs);

    println!();
    Ok(())
}

fn fsid_type_name(t: u8) -> &'static str {
    match t {
        0 => "FSID_DEV: device major/minor + inode",
        1 => "FSID_NUM: user-specified fsid number (pseudo-FS)",
        2 => "FSID_MAJOR_MINOR: explicit major+minor+inode (deprecated)",
        3 => "FSID_ENCODE_DEV: encoded device + inode",
        4 => "FSID_UUID4_INUM: 4-byte UUID prefix + inode",
        5 => "FSID_UUID8: 8-byte UUID prefix",
        6 => "FSID_UUID16: full 16-byte filesystem UUID",
        7 => "FSID_UUID16_INUM: export inode + generation + 16-byte UUID",
        _ => "unknown",
    }
}

fn fileid_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "FILEID_ROOT: mount/export root",
        0x01 => "INO32_GEN: 32-bit inode + generation",
        0x02 => "INO32_GEN_PARENT: 32-bit inode + gen + parent inode + parent gen",
        0x4d => "BTRFS_WITHOUT_PARENT: objectid + root_objectid + generation",
        0x4e => "BTRFS_WITH_PARENT: objectid + root + gen + parent",
        0x4f => "BTRFS_WITH_PARENT_ROOT: objectid + root + gen + parent + parent_root",
        0x51 => "UDF_WITHOUT_PARENT: block + partref + generation",
        0x52 => "UDF_WITH_PARENT: block + partref + gen + parent",
        0x61 => "NILFS_WITHOUT_PARENT: checkpoint + inode + generation",
        0x62 => "NILFS_WITH_PARENT: checkpoint + inode + gen + parent",
        0x71 => "FAT_WITHOUT_PARENT: generation + i_pos",
        0x81 => "INO64_GEN: 64-bit inode + generation (XFS, EROFS)",
        0x82 => "INO64_GEN_PARENT: 64-bit inode + gen + parent",
        0xb1 => "BCACHEFS_WITHOUT_PARENT: inode + subvol + generation",
        0xb2 => "BCACHEFS_WITH_PARENT: inode + subvol + gen + parent",
        0xff => "FILEID_INVALID",
        _ => "unknown/filesystem-specific",
    }
}

fn fsid_data_size(fsid_type: u8) -> usize {
    match fsid_type {
        0 | 3..=5 => 8,
        1 => 4,
        2 => 12,
        6 => 16,
        7 => 24,
        _ => 0,
    }
}

fn read_le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let s = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn read_le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let s = data.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn hex_str(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_fsid(fsid_type: u8, data: &[u8]) {
    match fsid_type {
        0 => {
            let dev_major = data.get(0..2).and_then(|b| b.try_into().ok()).map_or(0, u16::from_le_bytes);
            let dev_minor = data.get(2..4).and_then(|b| b.try_into().ok()).map_or(0, u16::from_le_bytes);
            let ino = read_le_u32(data, 4).unwrap_or(0);
            println!("    dev_major    = {dev_major}");
            println!("    dev_minor    = {dev_minor}");
            println!("    export_ino   = {ino}");
        },
        1 => {
            let num = read_le_u32(data, 0).unwrap_or(0);
            println!("    fsid_num     = {num} {}", if num == 0 { "(pseudo-root)".dimmed() } else { "".dimmed() });
        },
        3 => {
            let dev = read_le_u32(data, 0).unwrap_or(0);
            let ino = read_le_u32(data, 4).unwrap_or(0);
            println!("    encoded_dev  = 0x{dev:08x}");
            println!("    export_ino   = {ino}");
        },
        4 => {
            let ino = read_le_u32(data, 0).unwrap_or(0);
            let uuid_bytes = data.get(4..8).unwrap_or(&[]);
            println!("    export_ino   = {ino}");
            println!("    uuid_prefix  = {}", hex_str(uuid_bytes));
        },
        5 => {
            println!("    uuid_prefix  = {}", hex_str(data));
        },
        6 => {
            println!("    uuid         = {}", hex_str(data));
        },
        7 => {
            let export_ino = read_le_u32(data, 0).unwrap_or(0);
            let export_gen = read_le_u32(data, 4).unwrap_or(0);
            let uuid_bytes = data.get(8..24).unwrap_or(&[]);
            println!("    export_ino   = {export_ino}");
            println!("    export_gen   = {export_gen}");
            println!("    uuid         = {}", hex_str(uuid_bytes));
        },
        _ => {
            println!("    raw          = {}", hex_str(data));
        },
    }
}

fn decode_fileid(fileid_type: u8, data: &[u8]) {
    match fileid_type {
        0x01 => {
            let ino = read_le_u32(data, 0).unwrap_or(0);
            let generation = read_le_u32(data, 4).unwrap_or(0);
            println!("    inode        = {ino}");
            println!("    generation   = {generation}");
        },
        0x02 => {
            let ino = read_le_u32(data, 0).unwrap_or(0);
            let generation = read_le_u32(data, 4).unwrap_or(0);
            let pino = read_le_u32(data, 8).unwrap_or(0);
            let pgen = read_le_u32(data, 12).unwrap_or(0);
            println!("    inode        = {ino}");
            println!("    generation   = {generation}");
            println!("    parent_inode = {pino}");
            println!("    parent_gen   = {pgen}");
        },
        0x4d..=0x4f => {
            let objectid = read_le_u64(data, 0).unwrap_or(0);
            let root_objectid = read_le_u64(data, 8).unwrap_or(0);
            let generation = read_le_u32(data, 16).unwrap_or(0);
            println!("    objectid       = {objectid} {}", btrfs_object_label(objectid).dimmed());
            println!("    root_objectid  = {root_objectid} {}", btrfs_object_label(root_objectid).dimmed());
            println!("    generation     = {generation}");
            if fileid_type >= 0x4e && data.len() >= 28 {
                let parent = read_le_u64(data, 20).unwrap_or(0);
                let pgen = read_le_u32(data, 28).unwrap_or(0);
                println!("    parent_objectid = {parent}");
                println!("    parent_gen      = {pgen}");
            }
        },
        0x51 | 0x52 => {
            let block = read_le_u32(data, 0).unwrap_or(0);
            let partref = data.get(4..6).and_then(|b| b.try_into().ok()).map_or(0, u16::from_le_bytes);
            let generation = read_le_u32(data, 8).unwrap_or(0);
            println!("    block        = {block}");
            println!("    partref      = {partref}");
            println!("    generation   = {generation}");
        },
        0x61 | 0x62 => {
            let cno = read_le_u64(data, 0).unwrap_or(0);
            let ino = read_le_u64(data, 8).unwrap_or(0);
            let generation = read_le_u32(data, 16).unwrap_or(0);
            println!("    checkpoint   = {cno}");
            println!("    inode        = {ino}");
            println!("    generation   = {generation}");
        },
        0x81 | 0x82 => {
            let ino = read_le_u64(data, 0).unwrap_or(0);
            let generation = read_le_u32(data, 8).unwrap_or(0);
            println!("    inode        = {ino} (64-bit)");
            println!("    generation   = {generation}");
            if fileid_type == 0x82 && data.len() >= 24 {
                let pino = read_le_u64(data, 12).unwrap_or(0);
                let pgen = read_le_u32(data, 20).unwrap_or(0);
                println!("    parent_inode = {pino}");
                println!("    parent_gen   = {pgen}");
            }
        },
        0xb1 | 0xb2 => {
            let ino = read_le_u64(data, 0).unwrap_or(0);
            let subvol = read_le_u32(data, 8).unwrap_or(0);
            let generation = read_le_u32(data, 12).unwrap_or(0);
            println!("    inode        = {ino}");
            println!("    subvolume    = {subvol}");
            println!("    generation   = {generation}");
        },
        _ => {
            println!("    raw          = {}", hex_str(data));
        },
    }
}

fn btrfs_object_label(id: u64) -> String {
    match id {
        5 => "(fs-tree root)".to_owned(),
        256 => "(default subvolume)".to_owned(),
        id if id >= 256 => format!("(subvolume {id})"),
        _ => String::new(),
    }
}

fn print_assessment(fsid_type: u8, fileid_type: u8, bytes: &[u8], fs: crate::engine::file_handle::FsType) {
    match (fsid_type, fileid_type) {
        (7, 1 | 2) => println!("    {} This handle has full export context and real inode data.", "[BEST]".bold().green()),
        (7, 0) => println!("    {} Export root with full context. Can be used to construct escape handles.", "[GOOD]".bold().green()),
        (6, 0x4d) => println!("    {} BTRFS handle reaches the BTRFS volume root, not the host root.", "[BTRFS]".bold().yellow()),
        (6, 1 | 2) => println!("    {} UUID-only with real inode. May resolve to pseudo-root on NFSv4.", "[CAUTION]".bold().yellow()),
        (6, 0) => println!("    {} UUID-only export root. Usable as escape seed on NFSv3.", "[GOOD]".bold().green()),
        (1, _) => println!("    {} Pseudo-FS synthetic handle. Not a real filesystem, cannot escape.", "[PSEUDO]".bold().red()),
        (4, 0) => println!("    {} Short-format export root (MOUNT v1). Usable as escape seed.", "[GOOD]".bold().green()),
        (4, 1) => println!("    {} Short-format with real inode. Usable on NFSv2/v3.", "[GOOD]".bold().green()),
        _ => println!("    {} Unknown handle type.", "[?]".bold()),
    }

    // ZFS-specific note: escape via ZFS root object 34
    if fs == crate::engine::file_handle::FsType::Zfs {
        println!("    ZFS dataset: escape targets object 34 (root directory) with gen=0.");
    }

    // Cross-protocol note
    if fsid_type != 1 && bytes.len() >= 8 {
        println!("    Handles are cross-protocol: this handle works on NFSv2, v3, and v4");
        println!("    (on servers that support the respective version).");
    }
}

/// Decode the ZFS `zfid_short_t` layout within a `FILEID_INO32_GEN` fileid.
///
/// ZFS encodes its FID as: `zf_len(u16` LE) + `zf_object`\[6\](LE) + `zf_gen`\[4\](LE),
/// totalling 12 bytes.  The standard `decode_fileid` would interpret the first 4 bytes
/// as a u32 inode and the next 4 as a generation, losing the real ZFS object number.
fn decode_zfs_fileid(data: &[u8]) {
    if data.len() < 12 {
        println!("    raw          = {}", hex_str(data));
        return;
    }
    let fid_len = data.get(0..2).and_then(|s| s.try_into().ok()).map_or(0u16, u16::from_le_bytes);
    // zf_object is a 6-byte LE integer (48-bit ZFS object ID)
    let mut obj_bytes = [0u8; 8];
    if let Some(src) = data.get(2..8) {
        obj_bytes[..6].copy_from_slice(src);
    }
    let object = u64::from_le_bytes(obj_bytes);
    let generation = read_le_u32(data, 8).unwrap_or(0);
    println!("    {} ZFS zfid_short_t", "(layout)".dimmed());
    println!("    zf_len       = {fid_len}");
    println!("    zf_object    = {object}{}", if object == 34 { "  (ZFS root directory object)".dimmed().to_string() } else { String::new() });
    println!("    zf_gen       = {generation}{}", if generation == 0 { "  (wildcard -- ZFS accepts gen=0 for root)".dimmed().to_string() } else { String::new() });
}

/// Decode an AWS Storage Gateway S3 File Gateway handle.
///
/// Format (16 bytes, all observed handles):
///   byte  0:     0x43 (ASCII 'C', gateway marker)
///   bytes 1-3:   share index (big-endian u24, observed: 000001, 000002, ...)
///   bytes 4-7:   version/type field (observed: 0a 01 00 00; tolerates mutation)
///   bytes 8-11:  zeros (reserved)
///   bytes 12-15: inode-like field (observed: same value as bytes 1-3 shifted, e.g. 00 01 00 00)
///
/// The STALE/BADHANDLE oracle works: a non-existent share index returns STALE,
/// an invalid format (e.g. all zeros at byte 0) returns BADHANDLE.
fn decode_aws_file_gateway(raw: &[u8]) {
    println!("  {}", "AWS Storage Gateway S3 File Gateway".bold().underline());
    println!("    {} Not a Linux knfsd handle. Custom AWS appliance format.", "[FGW]".bold().yellow());
    println!();

    let idx = u32::from_be_bytes([0, raw.get(1).copied().unwrap_or(0), raw.get(2).copied().unwrap_or(0), raw.get(3).copied().unwrap_or(0)]);
    let ver_field = raw.get(4..8).map_or_default(hex_str);
    let rsvd = raw.get(8..12).map_or_default(hex_str);
    let ino_equiv = read_le_u32(raw, 12).unwrap_or(0);

    println!("  {}", "Fields".bold().underline());
    println!("    marker       = 0x43 {}", "(gateway signature)".dimmed());
    println!("    share_index  = {idx}");
    println!("    version      = {ver_field} {}", "(tolerates mutation)".dimmed());
    println!("    reserved     = {rsvd}");
    println!("    inode_equiv  = {ino_equiv} {}", format!("(matches share_index << 8 = {})", idx * 256).dimmed());
    println!();

    println!("  {}", "Fingerprint".bold().underline());
    println!("    OS:         AwsStorageGateway");
    println!("    Filesystem: S3 (via gateway cache)");
    println!();

    println!("  {}", "Assessment".bold().underline());
    println!("    {} Handles are sequential share indices, not forgeable for intra-share files.", "[FGW]".bold().yellow());
    println!("    The STALE/BADHANDLE oracle works: brute-handle with incrementing share");
    println!("    index (bytes 1-3 and 13) can enumerate all NFS shares on this gateway.");
    println!("    NFSv4 LOOKUPP escapes the export boundary and discovers sibling shares.");
    println!("    Handles are bearer tokens: a handle from one share works without mounting it.");
    println!();
}

/// Decode a NetApp ONTAP (WAFL) file handle.
///
/// Format (44 bytes, confirmed on FSx for ONTAP, NetApp Release 9.19.1P4D1):
///
///   bytes  0- 3:  `00000000` -- header/padding (always zero)
///   bytes  4- 7:  volume ID (4 bytes, sequential per SVM volume)
///   bytes  8-11:  `00000000` -- padding
///   bytes 12-15:  flags (observed: `40000000`)
///   bytes 16-19:  generation / unique ID (4 bytes, per-volume)
///   bytes 20-35:  repeat of bytes 4-19 (parent = self for directory roots)
///   bytes 36-39:  flags (observed: `40000000`)
///   bytes 40-43:  `00000000` -- padding
///
/// The file-identifier block (bytes 4-19) is repeated at bytes 20-35 for
/// directory roots; for non-root files, the second block identifies the parent.
///
/// Oracle: STALE for wrong volume ID (right structure), BADHANDLE for zeroed
/// generation or truncated handles.  Stricter than Linux knfsd.
fn decode_netapp_ontap(raw: &[u8]) {
    println!("  {}", "NetApp ONTAP (WAFL)".bold().underline());
    println!("    {} Not a Linux knfsd handle. NetApp WAFL file handle format.", "[ONTAP]".bold().yellow());
    println!();

    // File identifier block (bytes 4-19)
    let vol_id = raw.get(4..8).map_or_default(hex_str);
    let file_pad = raw.get(8..12).map_or_default(hex_str);
    let file_flags = raw.get(12..16).map_or_default(hex_str);
    let file_gen = raw.get(16..20).map_or_default(hex_str);

    // Parent identifier block (bytes 20-35)
    let par_vol = raw.get(20..24).map_or_default(hex_str);
    let par_pad = raw.get(24..28).map_or_default(hex_str);
    let par_flags = raw.get(28..32).map_or_default(hex_str);
    let par_gen = raw.get(32..36).map_or_default(hex_str);

    let is_root = raw.get(4..20) == raw.get(20..36);

    // Tail flags
    let tail = raw.get(36..44).map_or_default(hex_str);

    println!("  {}", "File Identifier (bytes 4-19)".bold().underline());
    println!("    volume_id    = {vol_id}");
    println!("    padding      = {file_pad}");
    println!("    flags        = {file_flags}");
    println!("    generation   = {file_gen}");
    println!();

    println!("  {}", "Parent Identifier (bytes 20-35)".bold().underline());
    println!("    volume_id    = {par_vol}");
    println!("    padding      = {par_pad}");
    println!("    flags        = {par_flags}");
    println!("    generation   = {par_gen}");
    if is_root {
        println!("    {} file == parent (directory root)", "(note)".dimmed());
    }
    println!();

    println!("  {} {}", "Tail (bytes 36-43):".bold(), tail);
    println!();

    println!("  {}", "Fingerprint".bold().underline());
    println!("    OS:         NetAppOntap");
    println!("    Filesystem: WAFL");
    println!();

    println!("  {}", "Assessment".bold().underline());
    println!("    {} WAFL handles cannot be forged via the Linux knfsd escape constructors.", "[ONTAP]".bold().yellow());
    println!("    The generation field is structurally validated: zeroing it returns BADHANDLE.");
    println!("    Volume ID mutations return STALE (right structure, wrong target).");
    println!("    NFSv4 LOOKUPP traverses junctions and reaches the SVM root and sibling volumes.");
    println!("    Handles are bearer tokens: a handle from /vol1 works when connected via /.");
    if is_root {
        println!("    This is a directory root (file == parent). Likely a MOUNT export root.");
    }
    println!();
}

/// Decode a Windows NFS (Services for NFS / nfssvr.sys) file handle.
///
/// Two formats exist:
///
/// **NFSv3** (32 bytes):
///   bytes  0- 7:  NTFS file reference number (6-byte MFT record + 2-byte sequence, LE)
///   bytes  8-15:  export root's NTFS file reference number (same layout)
///   bytes 16-21:  volume identifier (6 bytes, same across all exports on a volume)
///   bytes 22-31:  HMAC-SHA256 truncated to 10 bytes (all zeros if signing disabled)
///
/// **NFSv4.1** (28 bytes):
///   bytes  0- 7:  NTFS file reference number
///   bytes  8-11:  unknown (possibly truncated export ref or flags)
///   bytes 12-27:  HMAC-SHA256 truncated to 16 bytes
///
/// When HMAC signing is enabled (default), each handle's signature is computed
/// over the identification bytes using a server-side secret.  Modifying any byte
/// in the identification section invalidates the HMAC and the server returns
/// `NFS3ERR_BADHANDLE` ("Garbage arguments").  When disabled, all HMAC bytes are
/// zero and the server performs no integrity check -- arbitrary forgery is possible.
fn decode_windows_nfs(raw: &[u8]) {
    let fh = FileHandle::from_bytes(raw);
    let signing = FileHandleAnalyzer::check_windows_signing(&fh);
    let version = FileHandleAnalyzer::detect_windows_handle_version(&fh);

    let ver_label = match version {
        Some(crate::engine::file_handle::WindowsHandleVersion::V3) => "NFSv3 (32-byte)",
        Some(crate::engine::file_handle::WindowsHandleVersion::V41) => "NFSv4.1 (28-byte)",
        None => "unknown size",
    };

    println!("  {}", "Windows NFS (Services for NFS)".bold().underline());
    println!("    Format: {ver_label}");
    println!();

    if raw.len() == 32 {
        // NFSv3 format
        let file_ref = read_le_u64(raw, 0).unwrap_or(0);
        let mft_index = file_ref & 0xFFFF_FFFF_FFFF;
        let seq_num = (file_ref >> 48) & 0xFFFF;

        let export_ref = read_le_u64(raw, 8).unwrap_or(0);
        let export_mft = export_ref & 0xFFFF_FFFF_FFFF;
        let export_seq = (export_ref >> 48) & 0xFFFF;

        let vol_id = raw.get(16..22).map_or_default(hex_str);
        let hmac = raw.get(22..32).map_or_default(hex_str);
        let is_export_root = file_ref == export_ref;

        println!("  {}", "NTFS File Reference (bytes 0-7)".bold().underline());
        println!("    mft_record   = {mft_index}");
        println!("    sequence     = {seq_num}");
        println!("    raw          = {}", hex_str(raw.get(0..8).unwrap_or(&[])));
        if is_export_root {
            println!("    {} this is the export root directory", "(note)".dimmed());
        }
        println!();

        println!("  {}", "Export Root Reference (bytes 8-15)".bold().underline());
        println!("    mft_record   = {export_mft}");
        println!("    sequence     = {export_seq}");
        println!("    raw          = {}", hex_str(raw.get(8..16).unwrap_or(&[])));
        println!();

        println!("  {}", "Volume ID (bytes 16-21)".bold().underline());
        println!("    volume       = {vol_id}");
        println!();

        println!("  {}", "HMAC Signature (bytes 22-31)".bold().underline());
        println!("    hmac         = {hmac}");
    } else if raw.len() == 28 {
        // NFSv4.1 format
        let file_ref = read_le_u64(raw, 0).unwrap_or(0);
        let mft_index = file_ref & 0xFFFF_FFFF_FFFF;
        let seq_num = (file_ref >> 48) & 0xFFFF;
        let mid = raw.get(8..12).map_or_default(hex_str);
        let hmac = raw.get(12..28).map_or_default(hex_str);

        println!("  {}", "NTFS File Reference (bytes 0-7)".bold().underline());
        println!("    mft_record   = {mft_index}");
        println!("    sequence     = {seq_num}");
        println!("    raw          = {}", hex_str(raw.get(0..8).unwrap_or(&[])));
        println!();

        println!("  {}", "Middle (bytes 8-11)".bold().underline());
        println!("    raw          = {mid}");
        println!();

        println!("  {}", "HMAC Signature (bytes 12-27)".bold().underline());
        println!("    hmac         = {hmac}");
    } else {
        println!("  {}", "Fields".bold().underline());
        println!("    raw          = {}", hex_str(raw));
    }
    println!();

    println!("  {}", "Fingerprint".bold().underline());
    println!("    OS:         Windows (Services for NFS / nfssvr.sys)");
    println!("    Filesystem: NTFS");
    println!();

    println!("  {}", "Signing".bold().underline());
    match signing {
        crate::engine::file_handle::SigningStatus::Enabled => {
            println!("    {} Handle signing is ENABLED.", "[SIGNED]".bold().green());
            println!("    The server validates an HMAC over the identification bytes.");
            println!("    Handle forgery is blocked -- modifying any field invalidates the signature.");
        },
        crate::engine::file_handle::SigningStatus::Disabled => {
            println!("    {} Handle signing is DISABLED (F-2.3).", "[UNSIGNED]".bold().red());
            println!("    HMAC bytes are all zeros -- the server performs no integrity check.");
            println!("    Arbitrary handle forgery is possible: change the MFT record number");
            println!("    to access any file on the volume. MFT record 5 = root directory.");
            println!("    Use: nfswolf brute-handle --mask <vol-bytes>????000000000000000000000000000000000000000000");
        },
        crate::engine::file_handle::SigningStatus::NotApplicable => {
            println!("    Status: unknown (unexpected handle size)");
        },
    }
    println!();

    println!("  {}", "Assessment".bold().underline());
    if signing == crate::engine::file_handle::SigningStatus::Disabled {
        println!("    {} Signing disabled -- full volume access via handle forgery.", "[CRITICAL]".bold().red());
    } else {
        println!("    {} Handle signing blocks forgery. Export escape not possible.", "[SECURE]".bold().green());
        println!("    Windows NFS maps all AUTH_SYS UIDs to a single anonymous identity");
        println!("    (uid/gid 4294967294). UID spoofing has no effect on file access.");
        println!("    All files within each export are accessible to any authenticated client.");
    }
    println!();
}

/// Decode an Amazon EFS file handle.
///
/// EFS handles are 128-byte opaque tokens with no known internal structure.
/// They are the maximum NFS handle size (`NFS4_FHSIZE`) and are not forgeable.
/// The 64-bit inode numbers reported by GETATTR are large random values, not
/// sequential, confirming handles cannot be predicted from inode enumeration.
fn decode_amazon_efs(raw: &[u8]) {
    println!("  {}", "Amazon Elastic File System (EFS)".bold().underline());
    println!("    {} Opaque 128-byte handle. Not a Linux knfsd format.", "[EFS]".bold().yellow());
    println!();

    // Show first and last 16 bytes as a sample
    let head = raw.get(..16).map_or_default(hex_str);
    let tail = raw.get(112..128).map_or_default(hex_str);

    println!("  {}", "Structure".bold().underline());
    println!("    size         = {} bytes (NFS4_FHSIZE maximum)", raw.len());
    println!("    head (0-15)  = {head}");
    println!("    tail (112-)  = {tail}");
    println!("    internal     = opaque (no known field layout)");
    println!();

    println!("  {}", "Fingerprint".bold().underline());
    println!("    OS:         AmazonEfs");
    println!("    Filesystem: EFS (managed AWS NFS)");
    println!();

    println!("  {}", "Assessment".bold().underline());
    println!("    {} Handles are opaque and not forgeable. Brute-force is infeasible.", "[EFS]".bold().yellow());
    println!("    EFS supports NFSv4.0 and 4.1. It trusts AUTH_SYS uid/gid by default");
    println!("    (no_root_squash unless the file system policy denies ClientRootAccess).");
    println!("    There are no export boundaries to escape -- the entire file system is");
    println!("    one flat namespace. The attack surface is uid/gid trust, not handle forgery.");
    println!();
}
