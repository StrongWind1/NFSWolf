//! The client against a real NFSv4 server.
//!
//! Every test here is ignored unless asked for, and needs a server to be
//! named:
//!
//! ```text
//! NFS_TEST_HOST=<address> cargo test -p nfs-v4 --test integration live -- --ignored --nocapture
//! ```
//!
//! | Variable | Meaning | Default |
//! |----------|---------|---------|
//! | `NFS_TEST_HOST` | The server's address. Required; there is no default, so that nothing is ever tested by accident. | -- |
//! | `NFS_TEST_PORT` | The NFS port. | 2049 |
//! | `NFS_TEST_UID`, `NFS_TEST_GID` | The AUTH_SYS identity to present. | 0, 0 |
//! | `NFS_TEST_AUX_GIDS` | Supplementary groups for that identity, comma-separated. | none |
//! | `NFS_TEST_WRITE_DIR` | A directory on the server, as a path from the root of its namespace, that the tests may create and remove files in. Without it nothing is written. | unset |
//!
//! The NFSv4.0 callback test also needs the server to be able to open a
//! connection to this host: that is how NFSv4.0 calls a client back. The
//! pNFS input and output test needs `NFS_TEST_WRITE_DIR` to be on a file
//! system the server hands out flexible-files layouts for, with data
//! servers that speak NFSv3 (the Linux server's `pnfs` export option).
//!
//! The tests that only read walk the namespace from the root and change no
//! file: what they create on the server is a client ID, a session, and for
//! the stateful test an open and a read lock on the first readable file
//! they find, all of which they give back. A test for a minor version the
//! server does not speak says so and passes.
//!
//! The tests that write keep to `NFS_TEST_WRITE_DIR`, in files named
//! `nfs-v4-live-*` that they remove again. What a server may decline --
//! most of NFSv4.2 is OPTIONAL, and so is every delegation -- is printed,
//! not failed; what it does do is checked.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nfs_v4::attr::{Attr4, FATTR4_FS_LAYOUT_TYPES, FATTR4_FSID};
use nfs_v4::cb::{CallbackDispatcher, CbEvent, CbState, OffloadInfo4};
use nfs_v4::client::DirDelegationRequest;
use nfs_v4::client::LayoutCommitRequest;
use nfs_v4::pnfs::block::{BlockExtentState4, BlockLayoutUpdate4};
use nfs_v4::pnfs::flexfiles::FfDataServer4;
use nfs_v4::pnfs::scsi::{ScsiExtentState4, ScsiLayoutUpdate4, ScsiRange4, ScsiVolume4};
use nfs_v4::pnfs::{DeviceAddrBody, LayoutBody};
use nfs_v4::ssv::{Ssv, SsvCipher, SsvHash};
use nfs_v4::wire::{AttrRequest, OPEN4_SHARE_ACCESS_READ, OpenFlag4, Stateid4};
use nfs_v4::wire_v41::{GetDirDelegation4, LayoutIoMode4, LayoutReturnFile4, LayoutType4, OPEN4_SHARE_ACCESS_WANT_READ_DELEG, SECINFO_STYLE4_CURRENT_FH, SsvSpParms4, StateProtect4A, StateProtect4R, StateProtectOps4};
use nfs_v4::wire_v42::{AppDataBlock4, IO_ADVISE4_SEQUENTIAL};
use nfs_v4::{CopyOutcome, CopyRequest, DataContent4, Fattr4, LayoutGetRequest, LockType4, MinorVersion, Nfs4Client, Nfs4Error, Nfs4FileType, Nfs4Session, Nfs4Status, OpenRequest, OpenState, SessionParams, SetxattrOption4, StableHow4};
use onc_rpc_client::rpc::opaque_auth;
use onc_rpc_client::transport::tokio::TokioIo;
use onc_rpc_client::{AuthSys, DirectTransport, MuxTransport, RpcError, RpcTransport};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::mock::{R, W};

/// Where the tests go and who they go as.
struct Target {
    addr: SocketAddr,
    uid: u32,
    gid: u32,
    aux_gids: Vec<u32>,
    write_dir: Option<Vec<String>>,
}

fn var<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(v) => v.parse().unwrap_or_else(|_| panic!("{name}={v} does not parse")),
        Err(_) => default,
    }
}

fn target() -> Target {
    let host = std::env::var("NFS_TEST_HOST").expect("set NFS_TEST_HOST to the address of the NFSv4 server to test against");
    let ip: IpAddr = host.parse().unwrap_or_else(|_| panic!("NFS_TEST_HOST={host} is not an IP address"));
    let write_dir = std::env::var("NFS_TEST_WRITE_DIR").ok().map(|p| p.split('/').filter(|c| !c.is_empty()).map(str::to_owned).collect());
    let aux_gids = std::env::var("NFS_TEST_AUX_GIDS").map_or_else(|_| Vec::new(), |list| list.split(',').filter(|g| !g.is_empty()).map(|g| g.parse().unwrap_or_else(|_| panic!("NFS_TEST_AUX_GIDS has {g:?}, not a group number"))).collect());
    Target { addr: SocketAddr::new(ip, var("NFS_TEST_PORT", 2049)), uid: var("NFS_TEST_UID", 0), gid: var("NFS_TEST_GID", 0), aux_gids, write_dir }
}

/// Connect, from a privileged port when this process may bind one: servers
/// commonly refuse NFS from any other (RFC 2623 sec. 2.1).
async fn connect(target: &Target) -> TcpStream {
    connect_to(target.addr).await
}

async fn connect_to(addr: SocketAddr) -> TcpStream {
    for port in (800..1024).rev() {
        let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.expect("a socket");
        socket.set_reuseaddr(true).expect("SO_REUSEADDR");
        let local = SocketAddr::new(if addr.is_ipv4() { IpAddr::from([0, 0, 0, 0]) } else { IpAddr::from([0u16; 8]) }, port);
        match socket.bind(local) {
            Ok(()) => {
                if let Ok(stream) = socket.connect(addr).await {
                    return stream;
                }
            },
            // Not root: no privileged port is to be had.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => break,
            Err(_) => {},
        }
    }
    TcpStream::connect(addr).await.expect("connect to the server")
}

fn credential(target: &Target) -> opaque_auth<'static> {
    AuthSys::with_groups(target.uid, target.gid, &target.aux_gids, "nfs-v4-tests").to_opaque_auth(1)
}

type Direct = Nfs4Client<DirectTransport<TokioIo<TcpStream>>>;

async fn direct(target: &Target) -> Direct {
    Nfs4Client::new(DirectTransport::with_auth(TokioIo::new(connect(target).await), credential(target), opaque_auth::default()))
}

/// A client owner no other run of these tests has used.
fn owner(what: &str) -> String {
    format!("nfs-v4-live-{what}-{}-{:?}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()))
}

/// Open a session speaking `minor`. `None`, with a note, when the server
/// does not speak that minor version.
async fn open<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, minor: MinorVersion, what: &str) -> Option<Arc<nfs_v4::Nfs41Session>> {
    match client.open_session(&SessionParams::new(owner(what), minor)).await {
        Ok(session) => Some(session),
        Err(Nfs4Error::Status(Nfs4Status::MinorVersMismatch)) => {
            println!("{minor}: the server does not speak it; nothing to test");
            None
        },
        Err(e) => panic!("{minor}: could not open a session: {e}"),
    }
}

/// Destroy the session and the client ID behind it.
async fn close<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, minor: MinorVersion) {
    let clientid = client.session().expect("a session").clientid();
    client.close_session().await.expect("DESTROY_SESSION");
    client.destroy_clientid(clientid, minor).await.expect("DESTROY_CLIENTID");
}

/// A client whose connection also carries the backchannel, in a session
/// that says so, with what the server sends on it queued in the `CbState`.
/// `None`, with a note, when the server does not speak `minor`.
async fn with_backchannel(target: &Target, minor: MinorVersion, what: &str) -> Option<(Nfs4Client<MuxTransport>, Arc<CbState>)> {
    const CB_PROGRAM: u32 = 0x4000_0000;
    let (reader, writer) = connect(target).await.into_split();
    let events = Arc::new(CbState::new());
    let dispatcher = Arc::new(CallbackDispatcher::new(CB_PROGRAM, Arc::clone(&events)));
    let (transport, driver) = MuxTransport::with_callbacks(TokioIo::new(reader), TokioIo::new(writer), Arc::clone(&dispatcher) as Arc<dyn onc_rpc_client::CallbackService>);
    transport.set_credential(credential(target), opaque_auth::default());
    drop(tokio::spawn(driver.run()));
    let client = Nfs4Client::new(transport);
    let session = match client.open_session(&SessionParams::new(owner(what), minor).with_backchannel(CB_PROGRAM)).await {
        Ok(session) => session,
        Err(Nfs4Error::Status(Nfs4Status::MinorVersMismatch)) => {
            println!("{minor}: the server does not speak it; nothing to test");
            return None;
        },
        Err(e) => panic!("{minor}: could not open a session with a backchannel: {e}"),
    };
    dispatcher.add_session(*session.session_id(), session.back_chan().maxrequests);
    events.watch_session(Arc::clone(&session));
    println!("{minor}: session flags {:#x} (backchannel on this connection: {})", session.flags(), session.flags() & nfs_v4::wire_v41::CREATE_SESSION4_FLAG_CONN_BACK_CHAN != 0);
    Some((client, events))
}

/// Give back the delegation an OPEN came with, if it came with one.
///
/// A server with a backchannel may delegate on any open, the delegation
/// outlives the open it came with, and a client ID that holds one cannot
/// be destroyed (`NFS4ERR_CLIENTID_BUSY`).
async fn give_back<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, open: &OpenState) {
    if let Some(stateid) = open.delegation.stateid() {
        client.delegreturn(&open.fh, stateid).await.expect("DELEGRETURN");
    }
}

/// Give back a layout held on the whole of a file.
async fn return_layout<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, fh: &[u8], layout_type: LayoutType4, stateid: Stateid4) {
    let whole = LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid, body: Vec::new() };
    let _stateid = client.layoutreturn(Some(fh), layout_type, LayoutIoMode4::Any, nfs_v4::LayoutReturn4::File(whole), false).await.expect("LAYOUTRETURN");
}

/// Read an open file from its start to end-of-file.
async fn read_all<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, open: &OpenState) -> Vec<u8> {
    let mut data = Vec::new();
    loop {
        let (bytes, eof) = client.read_via_open(open, data.len() as u64, 65_536).await.expect("READ under the open");
        data.extend_from_slice(&bytes);
        if eof || bytes.is_empty() {
            return data;
        }
    }
}

/// Create `name` in `dir`, open for reading and writing, holding `data`.
async fn create_with<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, owner: &Nfs4Session, dir: &[u8], name: &str, data: &[u8]) -> OpenState {
    let attrs = Fattr4::from_attrs([Attr4::Mode(0o600)]).expect("attributes");
    let request = OpenRequest { openhow: OpenFlag4::Create(nfs_v4::wire::CreateHow4::Guarded(attrs)), ..OpenRequest::read_write(name) };
    let (file, info) = client.open(owner, dir, request).await.expect("OPEN to create");
    assert_eq!((info.size, info.mode), (Some(0), Some(0o600)), "a new file is empty and has the mode asked for");
    let mut written = 0;
    while written < data.len() {
        let (count, _, _) = client.write_via_open(&file, written as u64, StableHow4::Unstable, &data[written..(written + 65_536).min(data.len())]).await.expect("WRITE");
        assert!(count > 0, "the server accepted nothing");
        written += count as usize;
    }
    let _verifier = client.commit(&file.fh, 0, 0).await.expect("COMMIT");
    file
}

/// NFSv4.0 without any state: the root, its attributes, its entries.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_v40_reads_the_namespace() {
    let target = target();
    let client = direct(&target).await;
    let root = match client.get_root_fh().await {
        Ok(root) => root,
        Err(Nfs4Error::Status(Nfs4Status::MinorVersMismatch)) => {
            println!("NFSv4.0: the server does not speak it; nothing to test");
            return;
        },
        Err(e) => panic!("PUTROOTFH failed: {e}"),
    };
    let info = client.getattr(&root).await.expect("GETATTR of the root");
    assert_eq!(info.ftype, Some(nfs_v4::Nfs4FileType::Directory));
    let entries = client.readdir_plus(&root).await.expect("READDIR of the root");
    println!("NFSv4.0: root handle of {} bytes, {} entries", root.len(), entries.len());
    assert_eq!(client.list_dir(&root).await.expect("READDIR").len(), entries.len());
    if let Some(first) = entries.first() {
        let (fh, _info) = client.lookup(&root, &first.name).await.expect("LOOKUP of a listed name");
        assert_eq!(first.fh.as_deref().unwrap_or(&fh), fh.as_slice(), "READDIR's handle for an entry is the one LOOKUP gives");
    }
}

/// The session handshake and what runs in a session, without writing.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_session_lifecycle() {
    let target = target();
    for minor in [MinorVersion::V41, MinorVersion::V42] {
        let client = direct(&target).await;
        let Some(session) = open(&client, minor, "lifecycle").await else { continue };
        let id = client.exchange_id(&client.session_params().expect("session parameters")).await.expect("EXCHANGE_ID again");
        assert!(id.is_confirmed() && id.clientid == session.clientid(), "a confirmed client asking again is the same client");
        println!("{minor}: {} slots; server {:?} scope {:?} implementation {:?}", session.slot_count(), String::from_utf8_lossy(&id.server_owner.major_id), String::from_utf8_lossy(&id.server_scope), id.impl_id.as_ref().map(|i| (&i.name, &i.domain)));

        let root = client.get_root_fh().await.expect("PUTROOTFH in the session");
        let info = client.getattr(&root).await.expect("GETATTR");
        assert_eq!(info.ftype, Some(nfs_v4::Nfs4FileType::Directory));
        let entries = client.readdir_plus(&root).await.expect("READDIR");
        println!("{minor}: {} entries at the root", entries.len());

        // The lease is renewed by SEQUENCE alone.
        let state_owner = client.state_owner("live").await.expect("a session owner");
        let flags = client.renew(&state_owner).await.expect("a bare SEQUENCE");
        println!("{minor}: SEQUENCE status flags {flags:#x}");
        match client.secinfo_no_name(None, SECINFO_STYLE4_CURRENT_FH).await {
            Ok(flavors) => println!("{minor}: root security flavors {:?}", flavors.iter().map(|f| f.flavor).collect::<Vec<_>>()),
            Err(e) => println!("{minor}: SECINFO_NO_NAME: {e}"),
        }
        assert_eq!(client.test_stateid(Vec::new()).await.expect("TEST_STATEID of nothing"), []);
        // Every request used the one slot in order.
        assert_eq!(session.slots_in_use(), 0);
        assert!(session.slot_seqid(0).is_some_and(|next| next > 5), "slot 0 carried the requests: {:?}", session.slot_seqid(0));

        close(&client, minor).await;
        // The session is gone: a request in it is refused as such.
        let gone = client.compound_raw(minor.as_u32(), vec![session.sequence_op(&session.try_allocate_slot().expect("a free slot"), false)]).await.expect("a reply");
        assert_eq!(gone.nfs_status(), Nfs4Status::BadSession);
    }
}

/// Many calls at once on one connection, each on a slot of its own.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_concurrent_calls_share_a_session() {
    let target = target();
    let (reader, writer) = connect(&target).await.into_split();
    let (transport, driver) = MuxTransport::new(TokioIo::new(reader), TokioIo::new(writer));
    transport.set_credential(credential(&target), opaque_auth::default());
    drop(tokio::spawn(driver.run()));
    let client = Arc::new(Nfs4Client::new(transport));
    let minor = MinorVersion::V41;
    let Some(session) = open(&client, minor, "concurrent").await else { return };
    let root = client.get_root_fh().await.expect("PUTROOTFH");

    let mut tasks = Vec::new();
    for _ in 0..32 {
        let (client, root) = (Arc::clone(&client), root.clone());
        tasks.push(tokio::spawn(async move { client.getattr(&root).await.map(|info| info.fileid) }));
    }
    let mut fileids = Vec::new();
    for task in tasks {
        fileids.push(task.await.expect("the task").expect("GETATTR"));
    }
    assert!(fileids.windows(2).all(|pair| pair[0] == pair[1]), "every call got the root's attributes");
    let busy = (0..session.slot_count()).filter(|slot| session.slot_seqid(*slot).is_some_and(|next| next > 1)).count();
    println!("{minor}: 32 concurrent calls over {busy} of {} slots", session.slot_count());
    assert_eq!(session.slots_in_use(), 0);
    close(&client, minor).await;
}

/// The first regular file under `dir` that can be opened and read, with the
/// directory it is in: breadth first, a few levels down, a bounded number of
/// directories. A file that opens but will not read -- another client holds
/// a lock on it, say -- is closed again and passed over.
async fn find_readable_file<T: RpcTransport<Error = RpcError>>(client: &Nfs4Client<T>, owner: &nfs_v4::Nfs4Session, root: &[u8]) -> Option<(Vec<u8>, String, nfs_v4::OpenState)> {
    let mut queue = std::collections::VecDeque::from([(root.to_vec(), 0u8)]);
    let mut visited = 0;
    while let Some((dir, depth)) = queue.pop_front() {
        visited += 1;
        if visited > 64 {
            break;
        }
        let Ok(entries) = client.readdir_plus(&dir).await else { continue };
        for entry in entries {
            let Some(fh) = entry.fh.clone() else { continue };
            match entry.info.as_ref().and_then(|i| i.ftype) {
                Some(Nfs4FileType::Regular) => {
                    if let Ok((open, _info)) = client.open_read(owner, &dir, &entry.name).await {
                        // The first chunk a reader would ask for: a lock
                        // anywhere in it shows here.
                        match client.read_via_open(&open, 0, 65_536).await {
                            Ok(_) => return Some((dir, entry.name, open)),
                            Err(e) => {
                                println!("passing over {:?}: it opens, but READ says {e}", entry.name);
                                give_back(client, &open).await;
                                client.close_file(owner, &open).await.expect("CLOSE of a file passed over");
                            },
                        }
                    }
                },
                Some(Nfs4FileType::Directory) if depth < 3 => queue.push_back((fh, depth + 1)),
                _ => {},
            }
        }
    }
    None
}

/// Opens and locks on a real server, over a connection that also carries
/// the backchannel: open by name and by filehandle, read under the open,
/// take and release a read lock, and see what the server says of a
/// delegation.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_opens_and_locks_in_a_session() {
    let target = target();
    let minor = MinorVersion::V41;
    let Some((client, events)) = with_backchannel(&target, minor, "stateful").await else { return };

    let root = client.get_root_fh().await.expect("PUTROOTFH");
    let state_owner = client.state_owner("live").await.expect("a session owner");
    let Some((dir, name, by_name)) = find_readable_file(&client, &state_owner, &root).await else {
        println!("{minor}: no file this identity can open for reading; nothing more to test");
        close(&client, minor).await;
        return;
    };
    println!("{minor}: opened {name:?} by name; delegation: {:?}", by_name.delegation.delegation_type());
    assert!(by_name.confirmed);

    // The same file by its handle is the same open, widened.
    let (by_fh, info) = client.open(&state_owner, &by_name.fh, OpenRequest::by_filehandle(OPEN4_SHARE_ACCESS_READ).want(OPEN4_SHARE_ACCESS_WANT_READ_DELEG)).await.expect("OPEN by filehandle");
    assert_eq!(by_fh.stateid.other, by_name.stateid.other, "one open per owner and file");
    assert!(by_fh.stateid.seqid > by_name.stateid.seqid, "the second OPEN moved the stateid on");
    println!("{minor}: opened again by filehandle; asked for a read delegation and got {:?}", by_fh.delegation);
    // Either open may have come with a delegation, or both with the same one.
    let mut delegations: Vec<Stateid4> = [&by_name, &by_fh].into_iter().filter_map(|open| open.delegation.stateid()).collect();
    delegations.dedup_by_key(|stateid| stateid.other);
    for stateid in &delegations {
        events.hold_delegation(stateid);
    }

    // Read under the open, all of it.
    let size = info.size.expect("the size of an open file");
    assert_eq!(read_all(&client, &by_fh).await.len() as u64, size, "READ to end-of-file returns the file's size in bytes");
    println!("{minor}: read {size} bytes under the open stateid");

    // A read lock: taken, visible to the server as a stateid, released.
    let mut lock = client.lock(&state_owner, &by_fh, LockType4::ReadLt, 0, 16).await.expect("LOCK");
    assert_eq!(client.test_stateid(vec![by_fh.stateid, lock.lock_stateid]).await.expect("TEST_STATEID"), [Nfs4Status::Ok, Nfs4Status::Ok]);
    // Another reader is not in its way; this owner's own lock never is.
    assert_eq!(client.test_lock(&by_fh.fh, &state_owner.lock_owner("another reader"), LockType4::ReadLt, 0, 16).await.expect("LOCKT"), None);
    let _stateid = client.unlock(&by_fh.fh, &mut lock, LockType4::ReadLt, 0, 16).await.expect("LOCKU");
    assert!(lock.ranges.is_empty());

    // Give back whatever was delegated, then the open.
    for stateid in &delegations {
        assert_eq!(client.test_stateid(vec![*stateid]).await.expect("TEST_STATEID of a delegation"), [Nfs4Status::Ok]);
        client.delegreturn(&by_fh.fh, *stateid).await.expect("DELEGRETURN");
        events.release_delegation(stateid);
        let after = client.test_stateid(vec![*stateid]).await.expect("TEST_STATEID after DELEGRETURN");
        assert_ne!(after, [Nfs4Status::Ok], "a returned delegation's stateid is no longer good");
        println!("{minor}: returned the delegation; the server now says of its stateid: {}", after[0]);
    }
    client.close_file(&state_owner, &by_fh).await.expect("CLOSE");
    let after = client.test_stateid(vec![by_fh.stateid]).await.expect("TEST_STATEID after CLOSE");
    assert_ne!(after, [Nfs4Status::Ok], "a closed open's stateid is no longer good");
    println!("{minor}: after CLOSE the server says of the stateid: {}", after[0]);
    println!("{minor}: callbacks the server sent meanwhile: {}", events.pending());

    // A delegation on the directory the file is in: OPTIONAL to a server.
    match client.get_dir_delegation(&dir, DirDelegationRequest::default()).await {
        Ok(GetDirDelegation4::Granted(delegation)) => {
            println!("{minor}: GET_DIR_DELEGATION: granted, notifying of {:?}", delegation.notification);
            client.delegreturn(&dir, delegation.stateid).await.expect("DELEGRETURN of the directory delegation");
        },
        Ok(GetDirDelegation4::Unavailable { will_signal_deleg_avail }) => println!("{minor}: GET_DIR_DELEGATION: none to be had (the server will say when there is: {will_signal_deleg_avail})"),
        Err(Nfs4Error::Status(status)) => println!("{minor}: GET_DIR_DELEGATION: the server answered {status}"),
        Err(e) => panic!("GET_DIR_DELEGATION: {e}"),
    }
    close(&client, minor).await;
}

/// `SP4_SSV` state protection, where a server grants it: the SSV is set and
/// changed with `SET_SSV`, each side checking the other's digest.
///
/// A client is to ask for it over RPCSEC_GSS (RFC 8881 sec. 18.35.3), which
/// these tests do not speak, so a server that follows the RFC refuses and
/// the test says how.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_ssv_state_protection() {
    let target = target();
    let minor = MinorVersion::V41;
    let client = direct(&target).await;
    let asked = SsvSpParms4 { ops: StateProtectOps4::default(), hash_algs: vec![SsvHash::Sha256.oid().to_vec()], encr_algs: vec![SsvCipher::Aes256.oid().to_vec()], window: 4, num_gss_handles: 0 };
    let mut params = SessionParams::new(owner("ssv"), minor);
    params.state_protect = StateProtect4A::Ssv(asked.clone());
    let granted = match client.exchange_id(&params).await {
        Ok(reply) => reply.state_protect,
        Err(Nfs4Error::Status(status)) => {
            println!("{minor}: EXCHANGE_ID asking for SP4_SSV over AUTH_SYS: the server answered {status}");
            return;
        },
        Err(e) => panic!("EXCHANGE_ID asking for SP4_SSV: {e}"),
    };
    let StateProtect4R::Ssv(granted) = granted else {
        println!("{minor}: asked for SP4_SSV, and the server granted {granted:?}");
        return;
    };
    let mut ssv = Ssv::negotiated(&asked, &granted).expect("the algorithms that were offered");
    let _session = client.open_session(&params).await.expect("a session under SSV protection");
    let len = ssv.len();
    for change in [0x5a, 0xa5] {
        client.update_ssv(&mut ssv, &vec![change; len]).await.expect("SET_SSV, with a digest each way");
    }
    assert_eq!(ssv.sequence(), 2);
    println!("{minor}: SP4_SSV granted; the SSV was set twice with digests checked both ways");
    close(&client, minor).await;
}

/// Print what an operation a server may decline came to. Anything but a
/// status from the server is a failure of the client and panics.
fn note(minor: MinorVersion, what: &str, outcome: Result<String, Nfs4Error<RpcError>>) -> bool {
    match outcome {
        Ok(said) => {
            println!("{minor}: {what}: {said}");
            true
        },
        Err(Nfs4Error::Status(status)) => {
            println!("{minor}: {what}: the server answered {status}");
            false
        },
        Err(e) => panic!("{what}: {e}"),
    }
}

/// State in every minor version, and what NFSv4.2 added, in a directory
/// the tests may write to.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR"]
async fn live_state_and_v42_in_a_scratch_directory() {
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    for minor in [MinorVersion::V40, MinorVersion::V41, MinorVersion::V42] {
        let client = direct(&target).await;
        let in_session = minor != MinorVersion::V40;
        if in_session {
            if open(&client, minor, "scratch").await.is_none() {
                continue;
            }
        } else if let Err(Nfs4Error::Status(Nfs4Status::MinorVersMismatch)) = client.get_root_fh().await {
            println!("{minor}: the server does not speak it; nothing to test");
            continue;
        }
        let dir = client.lookup_fh(&path).await.expect("the scratch directory");
        // In NFSv4.0 this is SETCLIENTID and SETCLIENTID_CONFIRM, and every
        // OPEN, CLOSE and LOCK below carries the owner's sequence number.
        let state_owner = client.state_owner(&owner("state")).await.expect("a state owner");
        let name = format!("nfs-v4-live-{}-{}", minor.as_u32(), std::process::id());
        let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();

        let mut file = create_with(&client, &state_owner, &dir, &name, &payload).await;
        assert_eq!(file.confirmed, true, "the open is confirmed, by OPEN_CONFIRM where the server asked for it");
        assert_eq!(read_all(&client, &file).await, payload, "what was written reads back");
        println!("{minor}: created {name:?}, wrote and read back {} bytes", payload.len());

        // The same owner opening the file again, to read, has the one open.
        let (again, info) = client.open_read(&state_owner, &dir, &name).await.expect("a second OPEN");
        assert_eq!((again.stateid.other, info.size), (file.stateid.other, Some(150_000)));
        assert!(again.stateid.seqid > file.stateid.seqid, "the second OPEN moved the stateid on");
        file.stateid = again.stateid;

        // Locks: a write lock, a second range under the same lock-owner,
        // and what LOCKT says of them to their owner.
        let mut lock = client.lock(&state_owner, &file, LockType4::WriteLt, 0, 4096).await.expect("LOCK");
        let _stateid = client.lock_more(&file.fh, &mut lock, LockType4::ReadLt, 8192, 4096).await.expect("a second LOCK under the same lock-owner");
        assert_eq!(client.test_lock(&file.fh, &lock.lock_owner, LockType4::WriteLt, 0, 16_384).await.expect("LOCKT"), None, "an owner's own locks are not in its way");
        let held = client.test_lock(&file.fh, &state_owner.lock_owner("another"), LockType4::ReadLt, 0, 16_384).await.expect("LOCKT as another owner").expect("the write lock stands in another owner's way");
        assert_eq!((held.offset, held.length, held.locktype, &held.owner), (0, 4096, LockType4::WriteLt, &lock.lock_owner));
        if in_session {
            assert_eq!(client.test_stateid(vec![file.stateid, lock.lock_stateid]).await.expect("TEST_STATEID"), [Nfs4Status::Ok, Nfs4Status::Ok]);
        }
        // A write under the lock stateid is a write by the lock's owner.
        let (count, _, _) = client.write_at(&file.fh, lock.lock_stateid, 0, StableHow4::FileSync, b"locked").await.expect("WRITE under the lock stateid");
        assert_eq!(count, 6);
        let _stateid = client.unlock(&file.fh, &mut lock, LockType4::ReadLt, 8192, 4096).await.expect("LOCKU");
        let _stateid = client.unlock(&file.fh, &mut lock, LockType4::WriteLt, 0, 4096).await.expect("LOCKU");
        assert!(lock.ranges.is_empty());
        client.release_lockowner(lock.lock_owner.clone()).await.expect("RELEASE_LOCKOWNER");
        println!("{minor}: locked two ranges, wrote under the lock, unlocked");

        // Down to read-only: a WRITE under the open is then refused.
        let _stateid = client.open_downgrade(&state_owner, &mut file, OPEN4_SHARE_ACCESS_READ, 0).await.expect("OPEN_DOWNGRADE");
        let refused = client.write_via_open(&file, 0, StableHow4::FileSync, b"no").await.expect_err("a WRITE under a read-only open");
        assert_eq!(refused.nfs_status(), Some(Nfs4Status::Openmode), "{refused}");
        let mut expected = payload.clone();
        expected[..6].copy_from_slice(b"locked");
        assert_eq!(read_all(&client, &file).await, expected);
        client.close_file(&state_owner, &file).await.expect("CLOSE");
        println!("{minor}: downgraded to read-only, was refused a write, closed");

        // SETATTR of the size needs a stateid: here, of a fresh open.
        let (mut file, _) = client.open_rw(&state_owner, &dir, &name).await.expect("OPEN to read and write");
        let _set = client.setattr(&file.fh, file.stateid, Fattr4::from_attrs([Attr4::Size(100_000)]).expect("attributes")).await.expect("SETATTR of the size");
        expected.truncate(100_000);
        assert_eq!(client.getattr(&file.fh).await.expect("GETATTR").size, Some(100_000));

        if minor == MinorVersion::V42 {
            v42_in_a_scratch_directory(&client, &state_owner, &dir, &name, &file, &expected).await;
        }
        note(minor, "layout types of the file system", client.getattr_request(&file.fh, AttrRequest::of(&[FATTR4_FS_LAYOUT_TYPES])).await.map(|attrs| format!("{:?}", attrs.other)));
        if in_session {
            // What a server says of a layout here; the pNFS tests proper
            // are further down.
            match client.layoutget(&file.fh, LayoutGetRequest::whole_file(LayoutType4::FlexFiles, LayoutIoMode4::Read, file.stateid)).await {
                Ok(layout) => {
                    println!("{minor}: LAYOUTGET: {} segment(s)", layout.layouts.len());
                    return_layout(&client, &file.fh, LayoutType4::FlexFiles, layout.stateid).await;
                },
                Err(Nfs4Error::Status(status)) => println!("{minor}: LAYOUTGET: the server answered {status}"),
                Err(e) => panic!("LAYOUTGET: {e}"),
            }
        }

        give_back(&client, &file).await;
        file.delegation = nfs_v4::OpenDelegation4::None;
        client.close_file(&state_owner, &file).await.expect("CLOSE");
        let _cinfo = client.remove(&dir, &name).await.expect("REMOVE of the test file");
        assert_eq!(client.lookup(&dir, &name).await.expect_err("LOOKUP of a removed file").nfs_status(), Some(Nfs4Status::NoEnt));
        if in_session {
            close(&client, minor).await;
        }
    }
}

/// What NFSv4.2 added, on `file`: open to read and write, named `name` in
/// `dir`, holding `content`.
async fn v42_in_a_scratch_directory(client: &Direct, owner: &Nfs4Session, dir: &[u8], name: &str, file: &OpenState, content: &[u8]) {
    let expected = v42_sparse_files(client, file, content).await;
    v42_extended_attributes(client, file).await;
    v42_copies(client, owner, dir, name, file, &expected).await;
}

/// Holes and reservations: DEALLOCATE, SEEK, `READ_PLUS`, ALLOCATE. Returns
/// what the file holds afterwards.
async fn v42_sparse_files(client: &Direct, file: &OpenState, content: &[u8]) -> Vec<u8> {
    let minor = MinorVersion::V42;
    let mut expected = content.to_vec();

    // A hole, and the three ways of seeing it.
    if note(minor, "DEALLOCATE", client.deallocate(&file.fh, file.stateid, 32_768, 32_768).await.map(|()| "a hole of 32 KiB at 32 KiB".into())) {
        expected[32_768..65_536].fill(0);
    }
    note(minor, "SEEK", client.seek(&file.fh, file.stateid, 0, DataContent4::Hole).await.map(|(eof, at)| format!("first hole at {at}, eof={eof}")));
    note(minor, "READ_PLUS", client.read_plus(&file.fh, file.stateid, 0, 1 << 20).await.map(|(segments, eof)| format!("{} segments, eof={eof}", segments.len())));
    note(minor, "extents", client.data_extents(&file.fh, file.stateid).await.map(|extents| format!("{extents:?}")));
    let mut sparse = Vec::new();
    let read_plus = loop {
        match client.read_sparse(&file.fh, file.stateid, sparse.len() as u64, 65_536).await {
            Ok((bytes, eof)) => {
                let stalled = bytes.is_empty();
                sparse.extend_from_slice(&bytes);
                if eof || stalled {
                    break true;
                }
            },
            Err(Nfs4Error::Status(status)) => {
                println!("{minor}: READ_PLUS to the end: the server answered {status}");
                break false;
            },
            Err(e) => panic!("READ_PLUS: {e}"),
        }
    };
    if read_plus {
        assert_eq!(sparse, expected, "READ_PLUS returns the file, holes as zeroes");
        println!("{minor}: READ_PLUS returned all {} bytes, the hole as zeroes", sparse.len());
    }
    assert_eq!(read_all(client, file).await, expected, "READ agrees");
    note(minor, "ALLOCATE", client.allocate(&file.fh, file.stateid, 0, 200_000).await.map(|()| "reserved 200 000 bytes".into()));
    assert_eq!(read_all(client, file).await.get(..expected.len()), Some(expected.as_slice()), "ALLOCATE leaves the data alone");
    read_all(client, file).await
}

/// Extended attributes: SETXATTR, GETXATTR, LISTXATTRS, REMOVEXATTR.
async fn v42_extended_attributes(client: &Direct, file: &OpenState) {
    let minor = MinorVersion::V42;
    if note(minor, "SETXATTR", client.setxattr(&file.fh, "nfs-v4-live", b"value", SetxattrOption4::Create).await.map(|_| "created".into())) {
        assert_eq!(client.getxattr(&file.fh, "nfs-v4-live").await.expect("GETXATTR"), b"value");
        assert_eq!(client.setxattr(&file.fh, "nfs-v4-live", b"other", SetxattrOption4::Create).await.expect_err("creating an attribute that exists").nfs_status(), Some(Nfs4Status::Exist));
        let _cinfo = client.setxattr(&file.fh, "nfs-v4-live", b"other", SetxattrOption4::Replace).await.expect("SETXATTR to replace");
        assert_eq!(client.getxattr(&file.fh, "nfs-v4-live").await.expect("GETXATTR"), b"other");
        assert_eq!(client.listxattrs(&file.fh).await.expect("LISTXATTRS"), ["nfs-v4-live"]);
        let _cinfo = client.removexattr(&file.fh, "nfs-v4-live").await.expect("REMOVEXATTR");
        assert_eq!(client.getxattr(&file.fh, "nfs-v4-live").await.expect_err("GETXATTR of a removed attribute").nfs_status(), Some(Nfs4Status::NoXattr));
        assert!(client.listxattrs(&file.fh).await.expect("LISTXATTRS").is_empty());
        println!("{minor}: extended attribute created, replaced, listed, removed");
    }
}

/// A copy the server makes, a clone where the file system can share
/// blocks, and the two operations few servers have.
async fn v42_copies(client: &Direct, owner: &Nfs4Session, dir: &[u8], name: &str, file: &OpenState, expected: &[u8]) {
    let minor = MinorVersion::V42;
    let copy_name = format!("{name}-copy");
    let copy = create_with(client, owner, dir, &copy_name, b"").await;
    let request = CopyRequest { synchronous: true, ..CopyRequest::whole_file(&file.fh, file.stateid, &copy.fh, copy.stateid) };
    match client.copy(request).await {
        Ok(CopyOutcome::Done { count, committed, .. }) => {
            assert_eq!(count, expected.len() as u64, "COPY to the end of the source copies all of it");
            assert_eq!(read_all(client, &copy).await, expected, "the copy holds what the source does");
            println!("{minor}: COPY: the server copied {count} bytes ({committed:?})");
        },
        Ok(other) => println!("{minor}: COPY: {other:?}"),
        Err(Nfs4Error::Status(status)) => println!("{minor}: COPY: the server answered {status}"),
        Err(e) => panic!("COPY: {e}"),
    }
    if note(minor, "CLONE", client.clone_range(&file.fh, file.stateid, &copy.fh, copy.stateid, 0, 0, 0).await.map(|()| "shared the source's blocks".into())) {
        assert_eq!(read_all(client, &copy).await, expected, "the clone holds what the source does");
    }
    let adb = AppDataBlock4 { offset: 0, block_size: 4096, block_count: 2, reloff_blocknum: 0, block_num: 0, reloff_pattern: 8, pattern: b"nfs4".to_vec() };
    note(minor, "WRITE_SAME", client.write_same(&copy.fh, copy.stateid, StableHow4::FileSync, adb).await.map(|written| format!("{written:?}")));
    note(minor, "IO_ADVISE", client.io_advise(&file.fh, file.stateid, 0, 0, &[IO_ADVISE4_SEQUENTIAL]).await.map(|hints| format!("the server will act on hints {hints:?}")));
    give_back(client, &copy).await;
    client.close_file(owner, &copy).await.expect("CLOSE of the copy");
    let _cinfo = client.remove(dir, &copy_name).await.expect("REMOVE of the copy");
}

/// What a server sends on the backchannel, provoked in a scratch
/// directory: the recall of a delegation another client's open conflicts
/// with, and in NFSv4.2 the result of a copy made in the background.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR"]
async fn live_callbacks_in_a_scratch_directory() {
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    for minor in [MinorVersion::V41, MinorVersion::V42] {
        let Some((holder, events)) = with_backchannel(&target, minor, "holder").await else { continue };
        let dir = holder.lookup_fh(&path).await.expect("the scratch directory");
        let holding = holder.state_owner("holder").await.expect("a session owner");
        let name = format!("nfs-v4-live-recall-{}-{}", minor.as_u32(), std::process::id());
        let payload = vec![0x5a; 300_000];
        let created = create_with(&holder, &holding, &dir, &name, &payload).await;
        give_back(&holder, &created).await;
        holder.close_file(&holding, &created).await.expect("CLOSE");

        // Open to read, asking for a delegation. A server that has only
        // just seen the file written may hold one back for a while -- knfsd
        // does, as long as its own write handle on the file lingers -- so
        // ask a few times.
        let mut asked = 0;
        let reading = loop {
            let (open, _) = holder.open(&holding, &dir, OpenRequest::read(name.as_str()).want(OPEN4_SHARE_ACCESS_WANT_READ_DELEG)).await.expect("OPEN to read");
            asked += 1;
            if open.delegation.stateid().is_some() || asked == 10 {
                break open;
            }
            holder.close_file(&holding, &open).await.expect("CLOSE");
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        };
        if let Some(delegated) = reading.delegation.stateid() {
            events.hold_delegation(&delegated);
            println!("{minor}: holding a {:?} delegation", reading.delegation.delegation_type());

            // Another client wants to write the file. The server makes it
            // wait and recalls the delegation; the holder returns it.
            let (delayed, recalled) = contend_for(&target, minor, &dir, &name, &holder, &events, delegated).await;
            assert!(recalled, "another client opened the file to write while this one held a delegation that was never recalled");
            assert_eq!(holder.test_stateid(vec![delegated]).await.expect("TEST_STATEID"), [Nfs4Status::BadStateid], "the returned delegation is gone");
            println!("{minor}: CB_RECALL arrived on the backchannel and was answered with DELEGRETURN; the other client's OPEN went through after {delayed} NFS4ERR_DELAY");
        } else {
            println!("{minor}: the server delegated nothing ({:?}); no recall to provoke", reading.delegation);
        }

        if minor == MinorVersion::V42 {
            // A copy in the background ends with CB_OFFLOAD.
            let copy_name = format!("{name}-copy");
            let copy = create_with(&holder, &holding, &dir, &copy_name, b"").await;
            match holder.copy(CopyRequest::whole_file(&reading.fh, reading.stateid, &copy.fh, copy.stateid)).await {
                Ok(CopyOutcome::Started { copy_stateid, .. }) => {
                    let mut waited = 0;
                    let info = loop {
                        match events.next_event() {
                            Some(CbEvent::Offload { stateid, info, .. }) if stateid.other == copy_stateid.other => break info,
                            Some(other) => println!("{minor}: the server also sent {other:?}"),
                            None => {
                                waited += 1;
                                assert!(waited < 150, "no CB_OFFLOAD for the copy after 15 seconds");
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            },
                        }
                    };
                    let OffloadInfo4::Done(written) = info else { panic!("the background copy failed: {info:?}") };
                    assert_eq!(written.count, payload.len() as u64, "CB_OFFLOAD reports the bytes copied");
                    assert_eq!(read_all(&holder, &copy).await, payload, "the copy holds what the source does");
                    println!("{minor}: COPY ran in the background; CB_OFFLOAD reported {} bytes", written.count);
                },
                Ok(CopyOutcome::Done { count, .. }) => {
                    assert_eq!(count, payload.len() as u64);
                    println!("{minor}: COPY: the server copied {count} bytes before replying, though free to do it in the background");
                },
                Ok(other) => println!("{minor}: COPY: {other:?}"),
                Err(Nfs4Error::Status(status)) => println!("{minor}: COPY: the server answered {status}"),
                Err(e) => panic!("COPY: {e}"),
            }
            give_back(&holder, &copy).await;
            holder.close_file(&holding, &copy).await.expect("CLOSE of the copy");
            let _cinfo = holder.remove(&dir, &copy_name).await.expect("REMOVE of the copy");
        }

        holder.close_file(&holding, &reading).await.expect("CLOSE");
        let _cinfo = holder.remove(&dir, &name).await.expect("REMOVE of the test file");
        close(&holder, minor).await;
    }
}

/// Another client opening `name` in `dir` to write, while `holder` answers
/// the recall of the delegation that stands in its way. Returns how often
/// the open was put off, and whether a recall arrived.
async fn contend_for<T: RpcTransport<Error = RpcError>>(target: &Target, minor: MinorVersion, dir: &[u8], name: &str, holder: &Nfs4Client<T>, events: &CbState, delegated: Stateid4) -> (u32, bool) {
    let contender = direct(target).await;
    if minor != MinorVersion::V40 {
        let _session = open(&contender, minor, "contender").await.expect("a second session");
    }
    let contending = contender.state_owner(&owner("contender")).await.expect("a state owner");
    let (mut delayed, mut recalled) = (0, false);
    let writing = loop {
        match contender.open_write(&contending, dir, name).await {
            Ok((open, _)) => break open,
            Err(Nfs4Error::Status(Nfs4Status::Delay)) => delayed += 1,
            Err(e) => panic!("the contending OPEN: {e}"),
        }
        assert!(delayed < 150, "the contending OPEN was still delayed after 15 seconds");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        while let Some(event) = events.next_event() {
            let CbEvent::Recall { stateid, .. } = &event else {
                println!("{minor}: the server also sent {event:?}");
                continue;
            };
            assert_eq!(stateid.other, delegated.other, "the recall names the delegation held");
            assert!(holder.answer_callback(&event).await.expect("DELEGRETURN in answer to the recall"), "a recall is answered by returning");
            events.release_delegation(stateid);
            recalled = true;
        }
    };
    give_back(&contender, &writing).await;
    contender.close_file(&contending, &writing).await.expect("CLOSE by the contender");
    if minor != MinorVersion::V40 {
        close(&contender, minor).await;
    }
    (delayed, recalled)
}

/// NFSv4.0 has no backchannel: the server opens a connection to an address
/// the client gave in SETCLIENTID and calls it there. A delegation granted
/// to such a client is recalled over that connection.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST, NFS_TEST_WRITE_DIR and a server that can connect to this host"]
async fn live_v40_callbacks_in_a_scratch_directory() {
    const CB_PROGRAM: u32 = 0x4000_0000;
    const CALLBACK_IDENT: u32 = 7;
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V40;

    // Listen where the server can find this host: on the address this
    // host's own connection to it leaves from.
    let stream = connect(&target).await;
    let IpAddr::V4(local) = stream.local_addr().expect("the connection's local address").ip() else {
        println!("{minor}: the callback address is given here in the tcp netid's form; over IPv6 nothing is tested");
        return;
    };
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(local), 0)).await.expect("a listener for callbacks");
    let port = listener.local_addr().expect("the listener's address").port();
    // A universal address: the host, then the port's two bytes (RFC 5665 sec. 5.2.3.3).
    let universal = format!("{local}.{}.{}", port >> 8, port & 0xff);

    let events = Arc::new(CbState::new());
    let dispatcher = Arc::new(CallbackDispatcher::new(CB_PROGRAM, Arc::clone(&events)));
    dispatcher.add_callback_ident(CALLBACK_IDENT);
    let connections = Arc::new(AtomicUsize::new(0));
    let (service, counted) = (Arc::clone(&dispatcher), Arc::clone(&connections));
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _from)) = listener.accept().await {
            let _earlier = counted.fetch_add(1, Ordering::Relaxed);
            let serving = DirectTransport::new(TokioIo::new(stream));
            serving.set_callback_service(Some(Arc::clone(&service) as Arc<dyn onc_rpc_client::CallbackService>)).await;
            drop(tokio::spawn(async move { while serving.serve_one().await.is_ok() {} }));
        }
    });

    let holder = Nfs4Client::new(DirectTransport::with_auth(TokioIo::new(stream), credential(&target), opaque_auth::default()));
    if let Err(Nfs4Error::Status(Nfs4Status::MinorVersMismatch)) = holder.get_root_fh().await {
        println!("{minor}: the server does not speak it; nothing to test");
        return;
    }
    let holding = holder.establish_with_callback(&owner("v40-holder"), CB_PROGRAM, "tcp", &universal, CALLBACK_IDENT).await.expect("SETCLIENTID with a callback address");
    let dir = holder.lookup_fh(&path).await.expect("the scratch directory");
    let name = format!("nfs-v4-live-recall-0-{}", std::process::id());
    let created = create_with(&holder, &holding, &dir, &name, &[0x5a; 4096]).await;
    holder.close_file(&holding, &created).await.expect("CLOSE");

    // The server delegates only once it has tried the callback address and
    // found it answering, and not while its write handle on the file
    // lingers: ask a few times.
    let mut asked = 0;
    let reading = loop {
        let (open, _) = holder.open_read(&holding, &dir, &name).await.expect("OPEN to read");
        asked += 1;
        if open.delegation.stateid().is_some() || asked == 10 {
            break open;
        }
        holder.close_file(&holding, &open).await.expect("CLOSE");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    };
    println!("{minor}: the server opened {} connection(s) to the callback address", connections.load(Ordering::Relaxed));
    if let Some(delegated) = reading.delegation.stateid() {
        events.hold_delegation(&delegated);
        println!("{minor}: holding a {:?} delegation", reading.delegation.delegation_type());
        let (delayed, recalled) = contend_for(&target, minor, &dir, &name, &holder, &events, delegated).await;
        assert!(recalled, "another client opened the file to write while this one held a delegation that was never recalled");
        println!("{minor}: CB_RECALL arrived on the server's own connection and was answered with DELEGRETURN; the other client's OPEN went through after {delayed} NFS4ERR_DELAY");
    } else {
        println!("{minor}: the server delegated nothing ({:?}); no recall to provoke", reading.delegation);
    }
    holder.close_file(&holding, &reading).await.expect("CLOSE");
    let _cinfo = holder.remove(&dir, &name).await.expect("REMOVE of the test file");
    accepting.abort();
}

/// pNFS, where a server has it. Every directory found from the root, a
/// few levels down, is asked for its file system's layout types -- every
/// directory, because a server may offer layouts on one export of a file
/// system and not on the next. On the first that names any, a layout of
/// each type is fetched for a file, decoded, its NFS data servers looked
/// up, and returned.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST"]
async fn live_pnfs_layouts() {
    let target = target();
    let minor = MinorVersion::V41;
    let client = direct(&target).await;
    if open(&client, minor, "pnfs").await.is_none() {
        return;
    }
    let root = client.get_root_fh().await.expect("PUTROOTFH");

    // Breadth first.
    let mut queue = std::collections::VecDeque::from([(root, 0u8)]);
    let mut file_systems = std::collections::HashSet::new();
    let mut offering = None;
    let mut visited = 0;
    while let Some((dir, depth)) = queue.pop_front() {
        visited += 1;
        if visited > 400 {
            break;
        }
        let Ok(attrs) = client.getattr_request(&dir, AttrRequest::of(&[FATTR4_FSID, FATTR4_FS_LAYOUT_TYPES])).await else { continue };
        if let Some(fsid) = attrs.fsid {
            let _new = file_systems.insert(fsid);
        }
        if let Some(Attr4::FsLayoutTypes(types)) = attrs.other_attr(FATTR4_FS_LAYOUT_TYPES)
            && !types.is_empty()
        {
            offering = Some((dir, types.clone()));
            break;
        }
        if depth < 5
            && let Ok(entries) = client.readdir_plus(&dir).await
        {
            queue.extend(entries.into_iter().filter(|e| e.info.as_ref().and_then(|i| i.ftype) == Some(Nfs4FileType::Directory)).filter_map(|e| e.fh).map(|fh| (fh, depth + 1)));
        }
    }
    let Some((dir, types)) = offering else {
        println!("{minor}: none of the {visited} directories found under the root, on {} file systems, offers pNFS layouts", file_systems.len());
        close(&client, minor).await;
        return;
    };
    println!("{minor}: a file system offers layout types {types:?}");

    let state_owner = client.state_owner("live").await.expect("a session owner");
    let Some((_dir, name, file)) = find_readable_file(&client, &state_owner, &dir).await else {
        println!("{minor}: no file there this identity can open; no layout to ask for");
        close(&client, minor).await;
        return;
    };
    for layout_type in types {
        let reply = match client.layoutget(&file.fh, LayoutGetRequest::whole_file(layout_type, LayoutIoMode4::Read, file.stateid)).await {
            Ok(reply) => reply,
            Err(Nfs4Error::Status(status)) => {
                println!("{minor}: LAYOUTGET of a {layout_type:?} layout for {name:?}: the server answered {status}");
                continue;
            },
            Err(e) => panic!("LAYOUTGET: {e}"),
        };
        for segment in &reply.layouts {
            let body = segment.decode_body().unwrap_or_else(|e| panic!("the {layout_type:?} layout body does not decode ({e}): {}", crate::oracle::hex(&segment.body)));
            println!("{minor}: {layout_type:?} layout for {name:?}, bytes {}+{}: {body:?}", segment.offset, segment.length);
            // The layouts that name NFS data servers: where are they?
            let devices = match &body {
                LayoutBody::Files(layout) => vec![layout.deviceid],
                LayoutBody::FlexFiles(layout) => layout.mirrors.iter().flat_map(|m| m.data_servers.iter().map(|ds| ds.deviceid)).collect(),
                _ => Vec::new(),
            };
            for deviceid in devices {
                println!("{minor}: its device: {:?}", client.device(deviceid, layout_type).await.expect("GETDEVICEINFO"));
            }
        }
        return_layout(&client, &file.fh, layout_type, reply.stateid).await;
    }
    give_back(&client, &file).await;
    client.close_file(&state_owner, &file).await.expect("CLOSE");
    close(&client, minor).await;
}

/// The arguments or results of an NFSv3 call, already or still in XDR.
///
/// A flexible-files data server speaks NFSv3 here, which this crate does
/// not; the two calls the test makes there are written out by hand.
struct Xdr3(Vec<u8>);

impl onc_xdr::Pack for Xdr3 {
    fn packed_size(&self) -> usize {
        self.0.len()
    }

    fn pack(&self, out: &mut impl std::io::Write) -> onc_xdr::Result<usize> {
        out.write_all(&self.0)?;
        Ok(self.0.len())
    }
}

impl onc_xdr::Unpack for Xdr3 {
    fn unpack(input: &mut impl std::io::Read) -> onc_xdr::Result<(Self, usize)> {
        let mut all = Vec::new();
        let read = input.read_to_end(&mut all)?;
        Ok((Self(all), read))
    }
}

/// A connection to a flexible-files data server, as the identity the
/// layout says to use there.
struct DataServer {
    nfs3: DirectTransport<TokioIo<TcpStream>>,
    fh: Vec<u8>,
}

impl DataServer {
    /// NFSv3's program number, and the two of its procedures used here
    /// (RFC 1813 sec. 3.3.6 and 3.3.7).
    const NFS3: u32 = 100_003;
    const READ: u32 = 6;
    const WRITE: u32 = 7;
    /// `post_op_attr` when present: a `fattr3` of 21 words.
    const FATTR3: usize = 84;

    async fn call(&self, procedure: u32, args: Vec<u8>) -> Vec<u8> {
        let Xdr3(reply) = self.nfs3.call::<Xdr3, Xdr3>(Self::NFS3, 3, procedure, &Xdr3(args)).await.expect("an NFSv3 call to the data server");
        reply
    }

    /// `WRITE3`, synchronously. Returns the bytes the server took.
    async fn write(&self, offset: u64, data: &[u8]) -> u32 {
        const FILE_SYNC: u32 = 2;
        let reply = self.call(Self::WRITE, W::new().opaque(&self.fh).u64(offset).u32(data.len() as u32).u32(FILE_SYNC).opaque(data).done()).await;
        let mut r = R(&reply);
        let status = r.u32().expect("a status");
        assert_eq!(status, 0, "NFSv3 WRITE at the data server failed with status {status}");
        // wcc_data: the attributes before, six words when present, and after.
        if r.u32().expect("pre_op_attr") == 1 {
            r.0 = &r.0[24..];
        }
        if r.u32().expect("post_op_attr") == 1 {
            r.0 = &r.0[Self::FATTR3..];
        }
        r.u32().expect("a count")
    }

    /// `READ3`. Returns the data and whether it reached the end of the file.
    async fn read(&self, offset: u64, count: u32) -> (Vec<u8>, bool) {
        let reply = self.call(Self::READ, W::new().opaque(&self.fh).u64(offset).u32(count).done()).await;
        let mut r = R(&reply);
        let status = r.u32().expect("a status");
        assert_eq!(status, 0, "NFSv3 READ at the data server failed with status {status}");
        if r.u32().expect("post_op_attr") == 1 {
            r.0 = &r.0[Self::FATTR3..];
        }
        let (_count, eof) = (r.u32().expect("a count"), r.u32().expect("eof") == 1);
        (r.opaque().expect("the data"), eof)
    }
}

/// Get a flexible-files layout for the whole of `file` and connect to the
/// data server it names. Returns the connection and the layout stateid to
/// return the layout with.
async fn flexfiles_data_server(client: &Direct, file: &OpenState, iomode: LayoutIoMode4) -> (DataServer, Stateid4) {
    let reply = client.layoutget(&file.fh, LayoutGetRequest::whole_file(LayoutType4::FlexFiles, iomode, file.stateid)).await.expect("LAYOUTGET");
    let segment = reply.layouts.first().expect("a layout segment");
    assert_eq!((segment.offset, segment.layout_type), (0, LayoutType4::FlexFiles));
    let LayoutBody::FlexFiles(layout) = segment.decode_body().expect("a flexible-files layout body") else { panic!("not a flexible-files layout") };
    let FfDataServer4 { deviceid, fh_vers, user, group, .. } = layout.mirrors.first().and_then(|m| m.data_servers.first()).expect("a mirror with a data server").clone();
    let DeviceAddrBody::FlexFiles(device) = client.device(deviceid, LayoutType4::FlexFiles).await.expect("GETDEVICEINFO") else { panic!("not a flexible-files device") };
    let version = device.versions.first().expect("a version the data server speaks");
    assert_eq!((version.version, version.tightly_coupled), (3, false), "this test does its I/O over loosely coupled NFSv3: {version:?}");
    let addr = device.netaddrs.first().and_then(nfs_v4::Netaddr4::to_socket_addr).expect("the data server's address");
    // Loosely coupled: the layout says who to be at the data server.
    let (uid, gid) = (user.parse().expect("a numeric user"), group.parse().expect("a numeric group"));
    println!("{iomode:?} layout: {} mirror(s), flags {:#x}; data server speaks NFSv3 with rsize {} wsize {}; I/O there as uid {uid} gid {gid}", layout.mirrors.len(), layout.flags, version.rsize, version.wsize);
    let credential = AuthSys::with_groups(uid, gid, &[], "nfs-v4-tests").to_opaque_auth(1);
    let nfs3 = DirectTransport::with_auth(TokioIo::new(connect_to(addr).await), credential, opaque_auth::default());
    (DataServer { nfs3, fh: fh_vers.first().expect("a filehandle for the data server").clone() }, reply.stateid)
}

/// pNFS input and output through flexible-files layouts (RFC 8435): the
/// metadata server says where a file's data is and who to be there, the
/// data goes to that data server and comes from it, and the metadata
/// server serves the same bytes.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR on a file system with flexible-files layouts"]
async fn live_pnfs_io_through_flexfiles_layouts() {
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V41;
    let client = direct(&target).await;
    if open(&client, minor, "pnfs-io").await.is_none() {
        return;
    }
    let dir = client.lookup_fh(&path).await.expect("the scratch directory");
    let state_owner = client.state_owner("pnfs").await.expect("a session owner");
    let name = format!("nfs-v4-live-pnfs-{}", std::process::id());
    let mut expected: Vec<u8> = (0..100_000u32).map(|i| (i % 249) as u8).collect();
    let mut file = create_with(&client, &state_owner, &dir, &name, &expected).await;
    // A delegation would be recalled by the data server's own I/O.
    give_back(&client, &file).await;
    file.delegation = nfs_v4::OpenDelegation4::None;

    let types = client.getattr_request(&file.fh, AttrRequest::of(&[FATTR4_FS_LAYOUT_TYPES])).await.expect("GETATTR").other;
    if types.contains(&Attr4::FsLayoutTypes(vec![LayoutType4::FlexFiles])) {
        // The Linux server has a reader be the owner's UID plus one at the
        // data server, with the file's group: the group must be able to read.
        let _set = client.setattr(&file.fh, file.stateid, Fattr4::from_attrs([Attr4::Mode(0o640)]).expect("attributes")).await.expect("SETATTR of the mode");

        // Write through a read-write layout, at the data server.
        let (data_server, layout) = flexfiles_data_server(&client, &file, LayoutIoMode4::Rw).await;
        let patch = vec![0xd5; 8192];
        assert_eq!(data_server.write(4096, &patch).await, 8192, "the data server took the write");
        expected[4096..12_288].copy_from_slice(&patch);
        return_layout(&client, &file.fh, LayoutType4::FlexFiles, layout).await;
        assert_eq!(read_all(&client, &file).await, expected, "what went to the data server is what the metadata server serves");
        println!("{minor}: wrote 8192 bytes at the data server under a read-write layout; the metadata server serves them");

        // Read through a read layout, from the data server.
        let (data_server, layout) = flexfiles_data_server(&client, &file, LayoutIoMode4::Read).await;
        let mut read = Vec::new();
        loop {
            let (bytes, eof) = data_server.read(read.len() as u64, 32_768).await;
            read.extend_from_slice(&bytes);
            if eof || bytes.is_empty() {
                break;
            }
        }
        assert_eq!(read, expected, "the data server serves the whole file");
        return_layout(&client, &file.fh, LayoutType4::FlexFiles, layout).await;
        println!("{minor}: read all {} bytes from the data server under a read layout; both layouts returned", read.len());
    } else {
        println!("{minor}: the scratch directory's file system offers {types:?}, not flexible-files layouts; no I/O through one");
    }

    client.close_file(&state_owner, &file).await.expect("CLOSE");
    let _cinfo = client.remove(&dir, &name).await.expect("REMOVE of the test file");
    close(&client, minor).await;
}

/// A layout recalled. The Linux server lets one client at a time hold a
/// layout on a file: when a second asks, it is refused for the moment
/// (`NFS4ERR_RECALLCONFLICT`) and the first is sent `CB_LAYOUTRECALL`,
/// which it answers by returning the layout.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR on a file system with layouts"]
async fn live_layout_recall_in_a_scratch_directory() {
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V41;
    let Some((holder, events)) = with_backchannel(&target, minor, "layout-holder").await else { return };
    let dir = holder.lookup_fh(&path).await.expect("the scratch directory");
    let holding = holder.state_owner("holder").await.expect("a session owner");
    let name = format!("nfs-v4-live-layout-recall-{}", std::process::id());
    let mut file = create_with(&holder, &holding, &dir, &name, &[0x33; 4096]).await;
    give_back(&holder, &file).await;
    file.delegation = nfs_v4::OpenDelegation4::None;

    let offered = match holder.getattr_request(&file.fh, AttrRequest::of(&[FATTR4_FS_LAYOUT_TYPES])).await.expect("GETATTR").other_attr(FATTR4_FS_LAYOUT_TYPES) {
        Some(Attr4::FsLayoutTypes(types)) => types.first().copied(),
        _ => None,
    };
    if let Some(layout_type) = offered {
        let held = holder.layoutget(&file.fh, LayoutGetRequest::whole_file(layout_type, LayoutIoMode4::Read, file.stateid)).await.expect("LAYOUTGET");
        events.hold_layout(&file.fh);
        println!("{minor}: holding a {layout_type:?} layout");

        // Another client wants a layout on the same file.
        let contender = direct(&target).await;
        let _session = open(&contender, minor, "layout-contender").await.expect("a second session");
        let contending = contender.state_owner("contender").await.expect("a session owner");
        let (theirs, _) = contender.open_read(&contending, &dir, &name).await.expect("OPEN by the contender");
        let (mut refused, mut recalled) = (0, false);
        let granted = loop {
            match contender.layoutget(&theirs.fh, LayoutGetRequest::whole_file(layout_type, LayoutIoMode4::Read, theirs.stateid)).await {
                Ok(reply) => break reply,
                Err(Nfs4Error::Status(Nfs4Status::RecallConflict | Nfs4Status::Delay | Nfs4Status::LayoutTryLater) | Nfs4Error::LayoutTryLater { .. }) => refused += 1,
                Err(e) => panic!("the contending LAYOUTGET: {e}"),
            }
            assert!(refused < 150, "the contending LAYOUTGET was still refused after 15 seconds");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            while let Some(event) = events.next_event() {
                let CbEvent::LayoutRecall { layout_type: recalled_type, .. } = &event else {
                    println!("{minor}: the server also sent {event:?}");
                    continue;
                };
                assert_eq!(*recalled_type, layout_type, "the recall is of the layout held");
                assert!(holder.answer_callback(&event).await.expect("LAYOUTRETURN in answer to the recall"), "a recall of one file's layout is answered by returning it");
                events.release_layout(&file.fh);
                recalled = true;
            }
        };
        return_layout(&contender, &theirs.fh, layout_type, granted.stateid).await;
        if recalled {
            println!("{minor}: CB_LAYOUTRECALL arrived on the backchannel and was answered with LAYOUTRETURN; the other client's LAYOUTGET went through after being refused {refused} time(s)");
        } else {
            // A server may let both hold a layout; then nothing is recalled.
            assert_eq!(refused, 0, "the other client was refused a layout, yet nothing was recalled");
            println!("{minor}: the server gave both clients a layout; nothing to recall");
            return_layout(&holder, &file.fh, layout_type, held.stateid).await;
            events.release_layout(&file.fh);
        }
        contender.close_file(&contending, &theirs).await.expect("CLOSE by the contender");
        close(&contender, minor).await;
    } else {
        println!("{minor}: the scratch directory's file system offers no layouts; no recall to provoke");
    }

    holder.close_file(&holding, &file).await.expect("CLOSE");
    let _cinfo = holder.remove(&dir, &name).await.expect("REMOVE of the test file");
    close(&holder, minor).await;
}

/// pNFS block layouts (RFC 5663), where the scratch directory's file
/// system offers them: the extents of a file and the volume they are on
/// are fetched and decoded, for reading and for writing, and a
/// LAYOUTCOMMIT carries a block layout update.
///
/// The blocks themselves are neither read nor written: that takes the
/// storage device, which a client shares with the server over a SAN.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR on a file system with block layouts"]
async fn live_pnfs_block_layouts_in_a_scratch_directory() {
    const LAYOUT: LayoutType4 = LayoutType4::BlockVolume;
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V41;
    let client = direct(&target).await;
    if open(&client, minor, "pnfs-block").await.is_none() {
        return;
    }
    let dir = client.lookup_fh(&path).await.expect("the scratch directory");
    let state_owner = client.state_owner("pnfs").await.expect("a session owner");
    let name = format!("nfs-v4-live-block-{}", std::process::id());
    // Whole blocks, written and committed, so that they are on the volume.
    let mut file = create_with(&client, &state_owner, &dir, &name, &[0x77; 65_536]).await;
    give_back(&client, &file).await;
    file.delegation = nfs_v4::OpenDelegation4::None;

    let offered = match client.getattr_request(&file.fh, AttrRequest::of(&[FATTR4_FS_LAYOUT_TYPES])).await.expect("GETATTR").other_attr(FATTR4_FS_LAYOUT_TYPES) {
        Some(Attr4::FsLayoutTypes(types)) => types.clone(),
        _ => Vec::new(),
    };
    if offered.contains(&LAYOUT) {
        for (iomode, state) in [(LayoutIoMode4::Read, BlockExtentState4::ReadData), (LayoutIoMode4::Rw, BlockExtentState4::ReadWriteData)] {
            // The range to be read or written, not the whole file: asked
            // for a block layout to the end of the file (a length of all
            // ones), the Linux server answers NFS4ERR_IO.
            let request = LayoutGetRequest { length: 65_536, minlength: 4096, ..LayoutGetRequest::whole_file(LAYOUT, iomode, file.stateid) };
            let reply = client.layoutget(&file.fh, request).await.expect("LAYOUTGET");
            let segment = reply.layouts.first().expect("a layout segment");
            let LayoutBody::Block(layout) = segment.decode_body().unwrap_or_else(|e| panic!("the block layout body does not decode ({e}): {}", crate::oracle::hex(&segment.body))) else { panic!("not a block layout") };
            let extent = layout.extents.first().expect("an extent").clone();
            assert_eq!((extent.file_offset, &extent.state), (0, &state), "written data, from the start of the file: {extent:?}");
            assert!(extent.length >= 4096 && extent.length.is_multiple_of(512) && extent.storage_offset.is_multiple_of(512), "whole blocks of the volume: {extent:?}");
            assert_eq!(layout.extent_at(100).map(|e| e.storage_offset), Some(extent.storage_offset));
            println!("{minor}: {iomode:?} block layout: {} extent(s); the first is {} bytes of the file at byte {} of the volume, {:?}", layout.extents.len(), extent.length, extent.storage_offset, extent.state);

            let DeviceAddrBody::Block(device) = client.device(extent.vol_id, LAYOUT).await.expect("GETDEVICEINFO") else { panic!("not a block device address") };
            assert!(!device.volumes.is_empty(), "a volume to find the blocks on");
            println!("{minor}: its volume: {:?}", device.volumes);

            let stateid = reply.stateid;
            if iomode == LayoutIoMode4::Rw {
                // Tell the server which extents were written, as a client
                // does after writing to the volume: here none were, and
                // committing blocks that are already written changes nothing.
                let update = BlockLayoutUpdate4 { commit_list: vec![extent.clone()] }.encode_body().expect("a layout update");
                let request = LayoutCommitRequest { offset: 0, length: extent.length, reclaim: false, stateid, last_write_offset: None, time_modify: None, layoutupdate: nfs_v4::LayoutUpdate4 { layout_type: LAYOUT, body: update } };
                let new_size = client.layoutcommit(&file.fh, request).await.expect("LAYOUTCOMMIT with a block layout update");
                println!("{minor}: LAYOUTCOMMIT of that extent accepted (new size: {new_size:?})");
            }
            return_layout(&client, &file.fh, LAYOUT, stateid).await;
        }
        assert_eq!(read_all(&client, &file).await, [0x77; 65_536], "the file is as it was written");
    } else {
        println!("{minor}: the scratch directory's file system offers {offered:?}, not block layouts");
    }

    client.close_file(&state_owner, &file).await.expect("CLOSE");
    let _cinfo = client.remove(&dir, &name).await.expect("REMOVE of the test file");
    close(&client, minor).await;
}

/// pNFS SCSI layouts (RFC 8154), where the scratch directory's file system
/// offers them: the extents of a file and the logical unit they are on are
/// fetched and decoded, for reading and for writing, and a LAYOUTCOMMIT
/// carries a SCSI layout update.
///
/// As with block layouts, the blocks themselves are neither read nor
/// written: that takes the logical unit, and a reservation key registered
/// on it.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR on a file system with SCSI layouts"]
async fn live_pnfs_scsi_layouts_in_a_scratch_directory() {
    const LAYOUT: LayoutType4 = LayoutType4::Scsi;
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V41;
    let client = direct(&target).await;
    if open(&client, minor, "pnfs-scsi").await.is_none() {
        return;
    }
    let dir = client.lookup_fh(&path).await.expect("the scratch directory");
    let state_owner = client.state_owner("pnfs").await.expect("a session owner");
    let name = format!("nfs-v4-live-scsi-{}", std::process::id());
    // Whole blocks, written and committed, so that they are on the unit.
    let mut file = create_with(&client, &state_owner, &dir, &name, &[0x53; 65_536]).await;
    give_back(&client, &file).await;
    file.delegation = nfs_v4::OpenDelegation4::None;

    let offered = match client.getattr_request(&file.fh, AttrRequest::of(&[FATTR4_FS_LAYOUT_TYPES])).await.expect("GETATTR").other_attr(FATTR4_FS_LAYOUT_TYPES) {
        Some(Attr4::FsLayoutTypes(types)) => types.clone(),
        _ => Vec::new(),
    };
    if offered.contains(&LAYOUT) {
        for (iomode, state) in [(LayoutIoMode4::Read, ScsiExtentState4::ReadData), (LayoutIoMode4::Rw, ScsiExtentState4::ReadWriteData)] {
            // By range, as for a block layout.
            let request = LayoutGetRequest { length: 65_536, minlength: 4096, ..LayoutGetRequest::whole_file(LAYOUT, iomode, file.stateid) };
            let reply = client.layoutget(&file.fh, request).await.expect("LAYOUTGET");
            let segment = reply.layouts.first().expect("a layout segment");
            let LayoutBody::Scsi(layout) = segment.decode_body().unwrap_or_else(|e| panic!("the SCSI layout body does not decode ({e}): {}", crate::oracle::hex(&segment.body))) else { panic!("not a SCSI layout") };
            let extent = layout.extents.first().expect("an extent").clone();
            assert_eq!((extent.file_offset, &extent.state), (0, &state), "written data, from the start of the file: {extent:?}");
            assert!(extent.length >= 4096 && extent.length.is_multiple_of(512) && extent.storage_offset.is_multiple_of(512), "whole blocks of the unit: {extent:?}");
            println!("{minor}: {iomode:?} SCSI layout: {} extent(s); the first is {} bytes of the file at byte {} of the unit, {:?}", layout.extents.len(), extent.length, extent.storage_offset, extent.state);

            let DeviceAddrBody::Scsi(device) = client.device(extent.vol_id, LAYOUT).await.expect("GETDEVICEINFO") else { panic!("not a SCSI device address") };
            let Some(ScsiVolume4::Base { code_set, designator_type, designator, pr_key }) = device.volumes.first() else { panic!("a logical unit to find the blocks on: {device:?}") };
            assert!(!designator.is_empty() && *pr_key != 0, "a designator to find the unit by and a key to register on it");
            println!("{minor}: its logical unit: code set {code_set}, designator type {designator_type}, a designator of {} bytes, and a reservation key for this client", designator.len());

            if iomode == LayoutIoMode4::Rw {
                // The ranges written, as after writing to the unit: none
                // were, and committing what is already written changes nothing.
                let update = ScsiLayoutUpdate4 { commit_list: vec![ScsiRange4 { file_offset: 0, length: extent.length }] }.encode_body().expect("a layout update");
                let request = LayoutCommitRequest { offset: 0, length: extent.length, reclaim: false, stateid: reply.stateid, last_write_offset: None, time_modify: None, layoutupdate: nfs_v4::LayoutUpdate4 { layout_type: LAYOUT, body: update } };
                let new_size = client.layoutcommit(&file.fh, request).await.expect("LAYOUTCOMMIT with a SCSI layout update");
                println!("{minor}: LAYOUTCOMMIT of that range accepted (new size: {new_size:?})");
            }
            return_layout(&client, &file.fh, LAYOUT, reply.stateid).await;
        }
        assert_eq!(read_all(&client, &file).await, [0x53; 65_536], "the file is as it was written");
    } else {
        println!("{minor}: the scratch directory's file system offers {offered:?}, not SCSI layouts");
    }

    client.close_file(&state_owner, &file).await.expect("CLOSE");
    let _cinfo = client.remove(&dir, &name).await.expect("REMOVE of the test file");
    close(&client, minor).await;
}

/// A directory delegation granted and recalled, where a server grants one
/// (RFC 8881 sec. 18.39): the client may cache the directory until another
/// client changes it, which the server holds up while it recalls the
/// delegation.
#[tokio::test]
#[ignore = "needs NFS_TEST_HOST and NFS_TEST_WRITE_DIR on a server that grants directory delegations"]
async fn live_directory_delegation_in_a_scratch_directory() {
    let target = target();
    let Some(path) = &target.write_dir else {
        println!("NFS_TEST_WRITE_DIR is not set; nothing is written");
        return;
    };
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let minor = MinorVersion::V41;
    let Some((holder, events)) = with_backchannel(&target, minor, "dir-holder").await else { return };
    let dir = holder.lookup_fh(&path).await.expect("the scratch directory");

    let delegation = match holder.get_dir_delegation(&dir, DirDelegationRequest::default()).await {
        Ok(GetDirDelegation4::Granted(delegation)) => Some(delegation),
        Ok(GetDirDelegation4::Unavailable { will_signal_deleg_avail }) => {
            println!("{minor}: GET_DIR_DELEGATION: none to be had (the server will say when there is: {will_signal_deleg_avail})");
            None
        },
        Err(Nfs4Error::Status(status)) => {
            println!("{minor}: GET_DIR_DELEGATION: the server answered {status}");
            None
        },
        Err(e) => panic!("GET_DIR_DELEGATION: {e}"),
    };
    if let Some(delegation) = delegation {
        events.hold_delegation(&delegation.stateid);
        assert_eq!(holder.test_stateid(vec![delegation.stateid]).await.expect("TEST_STATEID"), [Nfs4Status::Ok], "the delegation's stateid is good");
        println!("{minor}: GET_DIR_DELEGATION: granted; notifications {:?}, child attributes {:?}, directory attributes {:?}", delegation.notification, delegation.child_attributes, delegation.dir_attributes);
        // A second request by the holder finds it already has one.
        match holder.get_dir_delegation(&dir, DirDelegationRequest::default()).await {
            Ok(again) => println!("{minor}: asked again: {again:?}"),
            Err(e) => println!("{minor}: asked again: {e}"),
        }

        // Another client changes the directory: it is made to wait while
        // the delegation is recalled.
        let contender = direct(&target).await;
        let _session = open(&contender, minor, "dir-contender").await.expect("a second session");
        let contending = contender.state_owner("contender").await.expect("a session owner");
        let name = format!("nfs-v4-live-dirdeleg-{}", std::process::id());
        let (mut delayed, mut recalled) = (0, false);
        let created = loop {
            let attrs = Fattr4::from_attrs([Attr4::Mode(0o600)]).expect("attributes");
            match contender.open(&contending, &dir, OpenRequest::create_new(name.as_str(), attrs)).await {
                Ok((open, _)) => break open,
                Err(Nfs4Error::Status(Nfs4Status::Delay)) => delayed += 1,
                Err(e) => panic!("the contending OPEN to create: {e}"),
            }
            assert!(delayed < 150, "the contending OPEN was still delayed after 15 seconds");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            while let Some(event) = events.next_event() {
                let CbEvent::Recall { stateid, fh, .. } = &event else {
                    println!("{minor}: the server also sent {event:?}");
                    continue;
                };
                assert_eq!((stateid.other, fh), (delegation.stateid.other, &dir), "the recall names the directory's delegation");
                assert!(holder.answer_callback(&event).await.expect("DELEGRETURN in answer to the recall"), "a recall is answered by returning");
                events.release_delegation(stateid);
                recalled = true;
            }
        };
        assert!(recalled, "another client changed the directory while this one held a delegation on it that was never recalled");
        assert_eq!(holder.test_stateid(vec![delegation.stateid]).await.expect("TEST_STATEID"), [Nfs4Status::BadStateid], "the returned delegation is gone");
        println!("{minor}: CB_RECALL of the directory delegation arrived and was answered with DELEGRETURN; the other client's create went through after {delayed} NFS4ERR_DELAY");
        give_back(&contender, &created).await;
        contender.close_file(&contending, &created).await.expect("CLOSE by the contender");
        let _cinfo = contender.remove(&dir, &name).await.expect("REMOVE of the test file");
        close(&contender, minor).await;
    }
    close(&holder, minor).await;
}
