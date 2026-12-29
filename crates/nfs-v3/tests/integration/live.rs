//! The client against a real NFSv3 server.
//!
//! Every test here is ignored unless asked for, and needs a server and an
//! export to be named:
//!
//! ```text
//! NFS_TEST_HOST=<address> NFS_TEST_EXPORT=<path> cargo test -p nfs-v3 --test integration live -- --ignored --nocapture --test-threads=1
//! ```
//!
//! | Variable | Meaning | Default |
//! |----------|---------|---------|
//! | `NFS_TEST_HOST` | The server's address. Required; there is no default, so that nothing is ever tested by accident. | -- |
//! | `NFS_TEST_EXPORT` | The export to mount. Required. | -- |
//! | `NFS_TEST_PORT` | The NFS port. | 2049 |
//! | `NFS_TEST_MOUNT_PORT` | The mount daemon's port. | asked of the portmapper on port 111 |
//! | `NFS_TEST_UID`, `NFS_TEST_GID` | The AUTH_SYS identity to present. | 0, 0 |
//! | `NFS_TEST_WRITE_DIR` | A directory, as a path from the root of the export, that the tests may create and remove files in. Without it nothing is written. | unset |
//!
//! The tests that only read mount the export, read what the server says
//! about the file system, list the export's root and read the start of the
//! first regular file they may. They change no file; what they leave behind
//! is nothing, since the mount table entry MNT adds is removed with UMNT.
//!
//! The tests that write keep to `NFS_TEST_WRITE_DIR`, in one directory named
//! `nfs-v3-live-*` that they remove again. What a server may decline is
//! printed, not failed; what it does do is checked.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use nfs_mount::MountClient;
use nfs_mount::wire::dirpath;
use nfs_v3::wire::{Nfs3Option, Nfs3Result, READDIR3args, READDIRPLUS3args, cookieverf3, sattr3};
use nfs_v3::{FileHandle, FileType, Nfs3Client, Nfs3Error, SpecialFile, WriteStable, access};
use onc_rpc_client::rpc::opaque_auth;
use onc_rpc_client::transport::tokio::TokioIo;
use onc_rpc_client::{AuthSys, DirectTransport};
use onc_rpcbind::{IPPROTO_TCP, PortmapperClient};
use onc_xdr::Opaque;
use tokio::net::{TcpSocket, TcpStream};

type Transport = DirectTransport<TokioIo<TcpStream>>;
type Client = Nfs3Client<Transport>;

/// Where the tests go and who they go as.
struct Target {
    ip: IpAddr,
    nfs_port: u16,
    export: String,
    uid: u32,
    gid: u32,
    write_dir: Option<String>,
}

fn var<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(v) => v.parse().unwrap_or_else(|_| panic!("{name}={v} does not parse")),
        Err(_) => default,
    }
}

fn target() -> Target {
    let host = std::env::var("NFS_TEST_HOST").expect("set NFS_TEST_HOST to the address of the NFSv3 server to test against");
    let ip: IpAddr = host.parse().unwrap_or_else(|_| panic!("NFS_TEST_HOST={host} is not an IP address"));
    let export = std::env::var("NFS_TEST_EXPORT").expect("set NFS_TEST_EXPORT to the export to mount");
    Target { ip, nfs_port: var("NFS_TEST_PORT", 2049), export, uid: var("NFS_TEST_UID", 0), gid: var("NFS_TEST_GID", 0), write_dir: std::env::var("NFS_TEST_WRITE_DIR").ok() }
}

/// Connect, from a privileged port when this process may bind one: servers
/// commonly refuse MOUNT and NFS from any other (RFC 2623 sec. 2.1).
async fn connect(addr: SocketAddr) -> TokioIo<TcpStream> {
    for port in (700..1024).rev() {
        let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.expect("a socket");
        socket.set_reuseaddr(true).expect("SO_REUSEADDR");
        let local = SocketAddr::new(if addr.is_ipv4() { IpAddr::from([0, 0, 0, 0]) } else { IpAddr::from([0u16; 8]) }, port);
        match socket.bind(local) {
            Ok(()) => {
                if let Ok(stream) = socket.connect(addr).await {
                    return TokioIo::new(stream);
                }
            },
            // Not root: no privileged port is to be had.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => break,
            Err(_) => {},
        }
    }
    TokioIo::new(TcpStream::connect(addr).await.expect("connect to the server"))
}

fn credential(t: &Target) -> opaque_auth<'static> {
    AuthSys::with_groups(t.uid, t.gid, &[t.gid], "nfs-v3-tests").to_opaque_auth(1)
}

/// The mount daemon, at the port given or the one the portmapper names.
async fn mountd(t: &Target) -> MountClient<Transport> {
    let port = match std::env::var("NFS_TEST_MOUNT_PORT") {
        Ok(p) => p.parse().expect("NFS_TEST_MOUNT_PORT is a port"),
        Err(_) => PortmapperClient::new(connect(SocketAddr::new(t.ip, 111)).await).getport(nfs_mount::wire::PROGRAM, nfs_mount::wire::MOUNT_V3, IPPROTO_TCP).await.expect("the portmapper names mountd's port"),
    };
    MountClient::v3(DirectTransport::with_auth(connect(SocketAddr::new(t.ip, port)).await, credential(t), opaque_auth::default()))
}

/// Mount the export and return a client and the export's root handle. The
/// mount table entry is taken out again at once: the handle stays good.
async fn mounted(t: &Target) -> (Client, FileHandle) {
    let mount = mountd(t).await;
    let granted = mount.mnt(dirpath(Opaque::borrowed(t.export.as_bytes()))).await.unwrap_or_else(|e| panic!("MNT {}: {e}", t.export));
    mount.umnt(dirpath(Opaque::borrowed(t.export.as_bytes()))).await.expect("UMNT");
    assert!(granted.bytes.len() <= nfs_v3::wire::NFS3_FHSIZE, "a root handle over NFS3_FHSIZE");
    let client = Nfs3Client::new(DirectTransport::with_auth(connect(SocketAddr::new(t.ip, t.nfs_port)).await, credential(t), opaque_auth::default()));
    (client, FileHandle::from_bytes(&granted.bytes))
}

fn mode(mode: u32) -> sattr3 {
    sattr3 { mode: Nfs3Option::Some(mode), ..sattr3::default() }
}

/// Every name in `dir`, by READDIRPLUS in pages small enough that a
/// directory of a few dozen entries takes several: the cookie and its
/// verifier are then what carries the listing on (RFC 1813 sec. 3.3.17).
/// Returns the names and the number of pages.
async fn names_by_readdirplus(c: &Client, dir: &FileHandle) -> (BTreeSet<Vec<u8>>, usize) {
    let mut names = BTreeSet::new();
    let (mut cookie, mut verf, mut pages) = (0u64, cookieverf3::default(), 0);
    loop {
        let args = READDIRPLUS3args { dir: dir.to_nfs_fh3(), cookie, cookieverf: verf, dircount: 512, maxcount: 4096 };
        let Nfs3Result::Ok(ok) = c.readdirplus(&args).await.expect("READDIRPLUS") else { panic!("READDIRPLUS refused") };
        pages += 1;
        for e in &ok.reply.entries.0 {
            assert!(names.insert(e.name.as_ref().to_vec()), "{:?} listed twice", String::from_utf8_lossy(e.name.as_ref()));
            cookie = e.cookie;
        }
        verf = ok.cookieverf;
        if ok.reply.eof || ok.reply.entries.0.is_empty() || pages > 10_000 {
            return (names, pages);
        }
    }
}

/// The same with READDIR (RFC 1813 sec. 3.3.16).
async fn names_by_readdir(c: &Client, dir: &FileHandle) -> (BTreeSet<Vec<u8>>, usize) {
    let mut names = BTreeSet::new();
    let (mut cookie, mut verf, mut pages) = (0u64, cookieverf3::default(), 0);
    loop {
        let args = READDIR3args { dir: dir.to_nfs_fh3(), cookie, cookieverf: verf, count: 1024 };
        let Nfs3Result::Ok(ok) = c.readdir(&args).await.expect("READDIR") else { panic!("READDIR refused") };
        pages += 1;
        for e in &ok.reply.entries.0 {
            assert!(names.insert(e.name.as_ref().to_vec()), "{:?} listed twice", String::from_utf8_lossy(e.name.as_ref()));
            cookie = e.cookie;
        }
        verf = ok.cookieverf;
        if ok.reply.eof || ok.reply.entries.0.is_empty() || pages > 10_000 {
            return (names, pages);
        }
    }
}

/// MOUNT: the export list names the export, MNT grants it with a list of
/// flavors, and DUMP and UMNT answer.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_mount_protocol() {
    let t = target();
    let mount = mountd(&t).await;
    mount.null().await.expect("NULL");
    let exports = mount.export().await.expect("EXPORT").into_inner();
    println!("{} export(s)", exports.len());
    assert!(exports.iter().any(|e| e.ex_dir.0.as_ref() == t.export.as_bytes()), "{} is not in the export list", t.export);

    let granted = mount.mnt(dirpath(Opaque::borrowed(t.export.as_bytes()))).await.expect("MNT");
    println!("root handle {} bytes, flavors {:?}", granted.bytes.len(), granted.auth_flavors);
    assert!(!granted.bytes.is_empty() && granted.bytes.len() <= 64);
    assert!(!granted.auth_flavors.is_empty(), "RFC 1813 sec. 5.2.1: the flavors the export takes");

    let table = mount.dump().await.expect("DUMP").into_inner();
    println!("{} mount table entries", table.len());
    mount.umnt(dirpath(Opaque::borrowed(t.export.as_bytes()))).await.expect("UMNT");

    // An export that does not exist is refused with a status, not a failure.
    let refused = mount.mnt(dirpath(Opaque::borrowed(b"/nfs-v3-live/no-such-export"))).await.expect_err("refused");
    println!("a missing export: {refused}");
    assert!(refused.is_denial(), "{refused:?}");
}

/// Everything a client can learn without changing anything.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_read_only() {
    let t = target();
    let (c, root) = mounted(&t).await;
    c.ping().await.expect("NULL");

    let attrs = c.attrs(&root).await.expect("GETATTR");
    assert_eq!(attrs.file_type, FileType::Directory);
    let info = c.info_fs(&root).await.expect("FSINFO");
    println!("FSINFO: rtmax {} rtpref {} wtmax {} wtpref {} dtpref {} properties {:#x}", info.rtmax, info.rtpref, info.wtmax, info.wtpref, info.dtpref, info.properties);
    assert!(info.rtmax >= info.rtpref && info.wtmax >= info.wtpref && info.rtpref > 0);
    let stat = c.stat_fs(&root).await.expect("FSSTAT");
    assert!(stat.total_bytes >= stat.free_bytes && stat.free_bytes >= stat.avail_bytes);
    let conf = c.path_conf(&root).await.expect("PATHCONF");
    println!("PATHCONF: {conf:?}");
    assert!(conf.name_max > 0);
    let granted = c.check_access(&root, access::ALL).await.expect("ACCESS");
    println!("ACCESS on the root as uid {}: {granted:#x}", t.uid);

    // Both ways of listing, in small pages, must give the same names.
    let (plus, pages) = names_by_readdirplus(&c, &root).await;
    println!("READDIRPLUS: {} entries in {pages} page(s)", plus.len());
    let (plain, pages) = names_by_readdir(&c, &root).await;
    println!("READDIR: {} entries in {pages} page(s)", plain.len());
    assert_eq!(plus, plain, "READDIR and READDIRPLUS disagree about the directory");

    // And the domain listing is those names again, with what LOOKUP says.
    let listing = c.list_dir_capped(&root, 100_000).await.expect("list");
    assert!(!listing.truncated);
    assert_eq!(listing.value.iter().map(|e| e.raw_name.clone()).collect::<BTreeSet<_>>(), plus);
    let mut read_one = false;
    for entry in listing.value.iter().filter(|e| e.name != "." && e.name != "..") {
        let (fh, _) = match c.resolve(&root, &entry.raw_name).await {
            Ok(found) => found,
            Err(e) => {
                println!("  {}: LOOKUP {e}", entry.name);
                continue;
            },
        };
        if let Some(listed) = &entry.handle {
            assert_eq!(listed, &fh, "{}: READDIRPLUS and LOOKUP give different handles", entry.name);
        }
        let Ok(attrs) = c.attrs(&fh).await else { continue };
        if let Some(listed) = entry.attrs {
            assert_eq!((listed.fileid, listed.file_type), (attrs.fileid, attrs.file_type), "{}", entry.name);
        }
        match attrs.file_type {
            FileType::Symlink => println!("  {} -> {:?}", entry.name, c.read_link(&fh).await),
            FileType::Regular if !read_one => match c.read_all_capped(&fh, 4096).await {
                Ok(data) => {
                    println!("  {}: read {} bytes of {} (cut: {})", entry.name, data.value.len(), attrs.size, data.truncated);
                    assert_eq!(data.value.len() as u64, attrs.size.min(4096));
                    assert_eq!(data.truncated, attrs.size > 4096);
                    read_one = true;
                },
                Err(e) => println!("  {}: READ {e}", entry.name),
            },
            _ => {},
        }
    }

    // The handle oracle: a handle that could be one, and one that cannot.
    let mut forged = root.as_bytes().to_vec();
    if let Some(last) = forged.last_mut() {
        *last ^= 0x5a;
    }
    for (what, handle) in [("the root handle with its last byte changed", forged), ("a 3-byte handle", vec![0xde, 0xad, 0xbe])] {
        match c.attrs(&FileHandle::from_bytes(&handle)).await {
            Ok(_) => println!("{what}: still a handle"),
            Err(nfs_v3::Nfs3Fault::Status(status)) => {
                println!("{what}: {status}");
                assert!(matches!(status, Nfs3Error::BadHandle | Nfs3Error::Stale), "{status}");
            },
            // Not a status at all: the server would not take the arguments,
            // and said so at the RPC layer. Linux answers both with a status;
            // Windows Server answers both this way.
            Err(refused) => println!("{what}: refused below NFS ({refused})"),
        }
    }
    // Whatever that was, the connection still serves.
    c.attrs(&root).await.expect("GETATTR after the refusals");
}

/// Everything that writes, inside one directory made for the run.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR"]
async fn live_write_cycle() {
    let t = target();
    let Some(write_dir) = t.write_dir.clone() else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing written");
        return;
    };
    let (c, root) = mounted(&t).await;
    let (parent, _) = c.walk(&root, &write_dir).await.unwrap_or_else(|e| panic!("{write_dir}: {e}"));
    let scratch = format!("nfs-v3-live-{}", std::process::id());
    c.create_dir(&parent, &scratch, mode(0o755)).await.expect("MKDIR");
    let (dir, _) = c.resolve(&parent, &scratch).await.expect("LOOKUP");

    // The three ways to create a file (RFC 1813 sec. 3.3.8).
    let file = c.create_file_guarded(&dir, "guarded", mode(0o644)).await.expect("CREATE GUARDED");
    let file = match file {
        Some(fh) => fh,
        None => c.resolve(&dir, "guarded").await.expect("LOOKUP").0,
    };
    assert_eq!(c.create_file_guarded(&dir, "guarded", mode(0o644)).await.expect_err("exists").status(), Some(Nfs3Error::Exist));
    match c.create_file_exclusive(&dir, "exclusive", *b"nfsv3liv").await {
        Ok(_) => {
            c.create_file_exclusive(&dir, "exclusive", *b"nfsv3liv").await.expect("the same exclusive create again");
            assert_eq!(c.create_file_exclusive(&dir, "exclusive", *b"another!").await.expect_err("another verifier").status(), Some(Nfs3Error::Exist));
            let (x, _) = c.resolve(&dir, "exclusive").await.expect("LOOKUP");
            assert_eq!(c.set_attrs(&x, mode(0o600)).await.expect("SETATTR").map(|a| a.mode & 0o777), Some(0o600));
            c.unlink(&dir, "exclusive").await.expect("REMOVE");
        },
        Err(e) => println!("exclusive create: {e}"),
    }

    // Unstable writes, then COMMIT: the verifiers must agree (sec. 3.3.21).
    let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let mut offset = 0usize;
    let mut verifier = None;
    while offset < content.len() {
        let end = (offset + 65_536).min(content.len());
        let ack = c.write_at(&file, offset as u64, &content[offset..end], WriteStable::Unstable).await.expect("WRITE");
        assert!(ack.count > 0 && ack.count as usize <= end - offset);
        assert_eq!(*verifier.get_or_insert(ack.verifier), ack.verifier, "the write verifier changed between two writes");
        offset += ack.count as usize;
    }
    assert_eq!(Some(c.commit_verifier(&file).await.expect("COMMIT")), verifier, "COMMIT's verifier is not the writes'");
    assert_eq!(Some(c.commit_range(&file, 0, 4096).await.expect("COMMIT of a range")), verifier);
    assert_eq!(c.read_all(&file, 1 << 20).await.expect("READ"), content);
    let synced = c.write_at(&file, 0, b"sync", WriteStable::FileSync).await.expect("WRITE");
    assert_eq!(synced.committed, nfs_v3::wire::stable_how::FILE_SYNC, "FILE_SYNC must be answered FILE_SYNC");

    // The SETATTR guard (sec. 3.3.2).
    let seen = c.attrs(&file).await.expect("GETATTR").ctime;
    let after = c.set_attrs_guarded(&file, mode(0o640), seen).await.expect("guarded SETATTR");
    println!("guarded SETATTR returned attributes: {}", after.is_some());
    let now = c.attrs(&file).await.expect("GETATTR");
    assert_eq!(now.mode & 0o777, 0o640);
    if now.ctime == seen {
        println!("the server's ctime did not move within its clock's resolution; the stale guard is not tried");
    } else {
        assert_eq!(c.set_attrs_guarded(&file, mode(0o666), seen).await.expect_err("a stale ctime").status(), Some(Nfs3Error::NotSync));
    }
    assert_eq!(c.set_attrs(&file, sattr3 { size: Nfs3Option::Some(10), ..sattr3::default() }).await.expect("truncate").map(|a| a.size), Some(10));

    // Links, a rename, special files.
    c.create_symlink(&dir, "link", "guarded", mode(0o777)).await.expect("SYMLINK");
    let (link, _) = c.resolve(&dir, "link").await.expect("LOOKUP");
    assert_eq!(c.read_link_raw(&link).await.expect("READLINK"), b"guarded");
    c.hard_link(&file, &dir, "hard").await.expect("LINK");
    assert_eq!(c.attrs(&file).await.expect("GETATTR").nlink, 2);
    c.rename_entry(&dir, "hard", &dir, "renamed").await.expect("RENAME");
    assert_eq!(c.resolve(&dir, "renamed").await.expect("LOOKUP").0, file);
    match c.make_node(&dir, "fifo", SpecialFile::Fifo, mode(0o600)).await {
        Ok(_) => assert_eq!(c.walk(&dir, "fifo").await.expect("LOOKUP").1.map(|a| a.file_type), Some(FileType::Fifo)),
        Err(e) => println!("MKNOD of a FIFO: {e}"),
    }
    match c.make_node(&dir, "null", SpecialFile::Character { major: 1, minor: 3 }, mode(0o600)).await {
        Ok(_) => assert_eq!(c.walk(&dir, "null").await.expect("LOOKUP").1.map(|a| (a.file_type, a.rdev)), Some((FileType::Character, (1, 3)))),
        Err(e) => println!("MKNOD of a character device as uid {}: {e}", t.uid),
    }

    // A name that is not UTF-8: created, listed and removed by its bytes.
    let latin1: &[u8] = b"caf\xe9";
    match c.create_file(&dir, latin1, mode(0o644)).await {
        Ok(_) => {
            let listing = c.list_dir(&dir, 1000).await.expect("list");
            assert!(listing.iter().any(|e| e.raw_name == latin1), "the name is not listed as its bytes");
            c.resolve(&dir, latin1).await.expect("LOOKUP by bytes");
            c.unlink(&dir, latin1).await.expect("REMOVE by bytes");
        },
        Err(e) => println!("a name that is not UTF-8: {e}"),
    }

    // A directory of several pages, listed both ways and by the domain API.
    let mut expected: BTreeSet<Vec<u8>> = c.list_dir(&dir, 1000).await.expect("list").into_iter().map(|e| e.raw_name).collect();
    for i in 0..80 {
        let name = format!("page-{i:02}");
        c.create_file(&dir, &name, mode(0o644)).await.expect("CREATE");
        expected.insert(name.into_bytes());
    }
    let (plus, plus_pages) = names_by_readdirplus(&c, &dir).await;
    let (plain, plain_pages) = names_by_readdir(&c, &dir).await;
    println!("{} entries: READDIRPLUS in {plus_pages} pages, READDIR in {plain_pages} pages", expected.len());
    assert!(plus_pages > 1 && plain_pages > 1, "the listing was meant to take several pages");
    assert_eq!(plus, expected, "READDIRPLUS across pages");
    assert_eq!(plain, expected, "READDIR across pages");
    let listing = c.list_dir_capped(&dir, 1000).await.expect("list");
    assert!(!listing.truncated);
    assert_eq!(listing.value.iter().map(|e| e.raw_name.clone()).collect::<BTreeSet<_>>(), expected);
    assert!(c.list_dir_capped(&dir, 10).await.expect("list").truncated);

    // Leave nothing behind.
    assert_eq!(c.remove_dir(&parent, &scratch).await.expect_err("not empty").status().map(|s| matches!(s, Nfs3Error::NotEmpty | Nfs3Error::Exist)), Some(true));
    for entry in c.list_dir(&dir, 1000).await.expect("list") {
        if entry.name != "." && entry.name != ".." {
            c.unlink(&dir, &entry.raw_name).await.unwrap_or_else(|e| panic!("REMOVE {}: {e}", entry.name));
        }
    }
    c.remove_dir(&parent, &scratch).await.expect("RMDIR");
    assert!(c.resolve(&parent, &scratch).await.expect_err("gone").is_not_found());
}
