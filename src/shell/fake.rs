//! A file system in memory behind [`ShellOps`], for the tests of the tree
//! commands: what they print and fetch can be checked against a tree whose
//! every reply is known, and whose calls can be made to overlap.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::ops::{Identity, IoSizes, ObservedIdentities, ReadReply, ShellDeviceType, ShellEntry, ShellFileInfo, ShellFileType, ShellHandle, ShellOps};
#[cfg(target_os = "linux")]
use super::ops::{ShellFsStat, ShellSetAttr};

/// What a node of the tree is.
#[derive(Debug, Clone)]
enum Kind {
    /// The names in a directory and the node each one is, in listing order.
    Dir(Vec<(Vec<u8>, usize)>),
    File(Vec<u8>),
}

#[derive(Debug, Clone)]
struct Node {
    kind: Kind,
    parent: usize,
    mode: u32,
    /// Calls on this node are refused.
    refused: bool,
    /// How long a call on this node takes.
    latency: Duration,
    /// The node is listed without attributes, as when the listing identity
    /// may not stat it.
    untyped: bool,
}

/// The tree and counters of the calls made on it.
pub(crate) struct FakeFs {
    nodes: Mutex<Vec<Node>>,
    /// READ and WRITE size, small so that a short file still takes several
    /// calls.
    chunk: u32,
    paced: bool,
    in_flight: AtomicUsize,
    pub(crate) peak: AtomicUsize,
    pub(crate) calls: AtomicUsize,
    observed: ObservedIdentities,
}

/// Counts a call as in flight for as long as it lives.
struct InFlight<'a>(&'a FakeFs);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let _ = self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The root directory's node.
pub(crate) const ROOT: usize = 0;

impl FakeFs {
    /// An empty tree whose READs and WRITEs move `chunk` bytes.
    pub(crate) fn new(chunk: u32) -> Self {
        let root = Node { kind: Kind::Dir(Vec::new()), parent: ROOT, mode: 0o755, refused: false, latency: Duration::from_millis(1), untyped: false };
        Self { nodes: Mutex::new(vec![root]), chunk, paced: false, in_flight: AtomicUsize::new(0), peak: AtomicUsize::new(0), calls: AtomicUsize::new(0), observed: ObservedIdentities::default() }
    }

    /// The same tree with a delay between calls configured.
    pub(crate) fn paced(mut self) -> Self {
        self.paced = true;
        self
    }

    fn add(&self, parent: usize, name: &str, kind: Kind, mode: u32) -> usize {
        let mut nodes = self.nodes.lock().unwrap();
        let id = nodes.len();
        nodes.push(Node { kind, parent, mode, refused: false, latency: Duration::from_millis(1), untyped: false });
        match &mut nodes[parent].kind {
            Kind::Dir(names) => names.push((name.as_bytes().to_vec(), id)),
            Kind::File(_) => panic!("{parent} is not a directory"),
        }
        id
    }

    /// Add the directory `name` to `parent`; returns its node.
    pub(crate) fn dir(&self, parent: usize, name: &str) -> usize {
        self.add(parent, name, Kind::Dir(Vec::new()), 0o755)
    }

    /// Add the file `name` holding `data` to `parent`; returns its node.
    pub(crate) fn file(&self, parent: usize, name: &str, data: &[u8]) -> usize {
        self.add(parent, name, Kind::File(data.to_vec()), 0o644)
    }

    /// Refuse every call on `node`.
    pub(crate) fn refuse(&self, node: usize) {
        self.nodes.lock().unwrap()[node].refused = true;
    }

    /// Make every call on `node` take `millis`.
    pub(crate) fn slow(&self, node: usize, millis: u64) {
        self.nodes.lock().unwrap()[node].latency = Duration::from_millis(millis);
    }

    /// List `node` without its attributes.
    pub(crate) fn untyped(&self, node: usize) {
        self.nodes.lock().unwrap()[node].untyped = true;
    }

    /// The handle of `node`.
    pub(crate) fn handle(node: usize) -> ShellHandle {
        ShellHandle(u32::try_from(node).unwrap().to_be_bytes().to_vec())
    }

    /// Every file of the tree as `path -> contents`, in path order.
    pub(crate) fn files(&self) -> Vec<(String, Vec<u8>)> {
        fn visit(nodes: &[Node], node: usize, path: &str, out: &mut Vec<(String, Vec<u8>)>) {
            match &nodes[node].kind {
                Kind::File(data) => out.push((path.to_owned(), data.clone())),
                Kind::Dir(names) => {
                    for (name, child) in names {
                        visit(nodes, *child, &format!("{path}/{}", String::from_utf8_lossy(name)), out);
                    }
                },
            }
        }
        let nodes = self.nodes.lock().unwrap();
        let mut out = Vec::new();
        visit(&nodes, ROOT, "", &mut out);
        out.sort();
        out
    }

    fn node_of(fh: &ShellHandle) -> usize {
        u32::from_be_bytes(fh.0.as_slice().try_into().expect("a handle of this file system")) as usize
    }

    fn info(node: usize, of: &Node) -> ShellFileInfo {
        let (file_type, size) = match &of.kind {
            Kind::Dir(_) => (ShellFileType::Directory, 4096),
            Kind::File(data) => (ShellFileType::Regular, data.len() as u64),
        };
        ShellFileInfo {
            file_type,
            mode: of.mode,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            size,
            fileid: node as u64,
            atime_secs: 0,
            #[cfg(target_os = "linux")]
            atime_nsecs: 0,
            mtime_secs: 0,
            #[cfg(target_os = "linux")]
            mtime_nsecs: 0,
            ctime_secs: 0,
            #[cfg(target_os = "linux")]
            ctime_nsecs: 0,
            used: size,
            rdev: (0, 0),
            fsid: 1,
        }
    }

    /// One call on `fh`: counted, as slow as the node says, and refused if
    /// the node is. Returns the node and a guard for the call's lifetime.
    async fn call(&self, fh: &ShellHandle) -> anyhow::Result<(usize, Node, InFlight<'_>)> {
        let id = Self::node_of(fh);
        let node = self.nodes.lock().unwrap()[id].clone();
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.peak.fetch_max(now, Ordering::SeqCst);
        let guard = InFlight(self);
        tokio::time::sleep(node.latency).await;
        if node.refused {
            anyhow::bail!("permission denied");
        }
        Ok((id, node, guard))
    }
}

struct NoCompleter;

impl super::complete::RemoteCompleter for NoCompleter {
    fn list_dir_entries(&self, _handle: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn resolve_path(&self, _start: &[u8], _components: &[Vec<u8>]) -> Option<Vec<u8>> {
        None
    }
}

impl ShellOps for FakeFs {
    async fn lookup(&self, dir: &ShellHandle, name: &[u8]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        let (_, node, _call) = self.call(dir).await?;
        let Kind::Dir(names) = &node.kind else { anyhow::bail!("not a directory") };
        let child = names.iter().find(|(known, _)| known == name).map(|(_, child)| *child).ok_or_else(|| anyhow::anyhow!("no such file"))?;
        let nodes = self.nodes.lock().unwrap();
        Ok((Self::handle(child), Self::info(child, &nodes[child])))
    }

    async fn lookup_path(&self, start: &ShellHandle, components: &[Vec<u8>]) -> anyhow::Result<(ShellHandle, ShellFileInfo)> {
        let mut at = start.clone();
        for name in components {
            at = self.lookup(&at, name).await?.0;
        }
        let info = self.getattr(&at).await?;
        Ok((at, info))
    }

    async fn getattr(&self, fh: &ShellHandle) -> anyhow::Result<ShellFileInfo> {
        let (id, node, _call) = self.call(fh).await?;
        Ok(Self::info(id, &node))
    }

    async fn list_dir(&self, dir: &ShellHandle) -> anyhow::Result<Vec<ShellEntry>> {
        let (id, node, _call) = self.call(dir).await?;
        let Kind::Dir(names) = &node.kind else { anyhow::bail!("not a directory") };
        let nodes = self.nodes.lock().unwrap();
        // `.` and `..` first, as an NFSv3 server lists them.
        let mut entries = vec![ShellEntry::new(b".".to_vec(), Some(Self::info(id, &node)), Some(dir.clone())), ShellEntry::new(b"..".to_vec(), Some(Self::info(node.parent, &nodes[node.parent])), Some(Self::handle(node.parent)))];
        for (name, child) in names {
            let of = &nodes[*child];
            let info = if of.untyped { None } else { Some(Self::info(*child, of)) };
            entries.push(ShellEntry::new(name.clone(), info, Some(Self::handle(*child))));
        }
        Ok(entries)
    }

    async fn read_at(&self, fh: &ShellHandle, offset: u64, count: u32) -> anyhow::Result<ReadReply> {
        let (_, node, _call) = self.call(fh).await?;
        let Kind::File(data) = &node.kind else { anyhow::bail!("is a directory") };
        let start = usize::try_from(offset).unwrap().min(data.len());
        let end = start.saturating_add(count.min(self.chunk) as usize).min(data.len());
        Ok(ReadReply { data: data[start..end].to_vec(), eof: end == data.len() })
    }

    async fn write_chunk(&self, fh: &ShellHandle, offset: u64, data: &[u8]) -> anyhow::Result<u32> {
        let (id, _, _call) = self.call(fh).await?;
        let mut nodes = self.nodes.lock().unwrap();
        let Kind::File(file) = &mut nodes[id].kind else { anyhow::bail!("is a directory") };
        let start = usize::try_from(offset).unwrap();
        if file.len() < start + data.len() {
            file.resize(start + data.len(), 0);
        }
        file[start..start + data.len()].copy_from_slice(data);
        Ok(u32::try_from(data.len()).unwrap())
    }

    fn io_sizes(&self, _fh: &ShellHandle) -> impl Future<Output = IoSizes> {
        std::future::ready(IoSizes { read: self.chunk, write: self.chunk })
    }

    fn paced(&self) -> bool {
        self.paced
    }

    async fn create_file(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        let (id, _, _call) = self.call(dir).await?;
        let node = self.add(id, &String::from_utf8_lossy(name), Kind::File(Vec::new()), mode);
        Ok(Self::handle(node))
    }

    async fn mkdir(&self, dir: &ShellHandle, name: &[u8], mode: u32) -> anyhow::Result<ShellHandle> {
        let (id, _, _call) = self.call(dir).await?;
        let node = self.add(id, &String::from_utf8_lossy(name), Kind::Dir(Vec::new()), mode);
        Ok(Self::handle(node))
    }

    fn remove(&self, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn rmdir(&self, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn rename(&self, _from_dir: &ShellHandle, _from: &[u8], _to_dir: &ShellHandle, _to: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn symlink(&self, _dir: &ShellHandle, _name: &[u8], _target: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn hard_link(&self, _fh: &ShellHandle, _dir: &ShellHandle, _name: &[u8]) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn mknod(&self, _dir: &ShellHandle, _name: &[u8], _dev_type: ShellDeviceType, _major: u32, _minor: u32, _mode: u32) -> impl Future<Output = anyhow::Result<ShellHandle>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn readlink(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<Vec<u8>>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn set_mode(&self, _fh: &ShellHandle, _mode: u32) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn set_owner(&self, _fh: &ShellHandle, _uid: Option<u32>, _gid: Option<u32>) -> impl Future<Output = anyhow::Result<()>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    fn uid(&self) -> u32 {
        1000
    }

    fn gid(&self) -> u32 {
        1000
    }

    fn machinename(&self) -> &'static str {
        "test"
    }

    fn identity(&self) -> Identity {
        Identity::new(1000, 1000, &[])
    }

    fn observed(&self) -> &ObservedIdentities {
        &self.observed
    }

    fn change_identity(&mut self, _uid: u32, _gid: u32, _hostname: &str) -> anyhow::Result<()> {
        Ok(())
    }

    fn version_name(&self) -> &'static str {
        "fake"
    }

    fn supports_mknod(&self) -> bool {
        false
    }

    fn supports_identity_change(&self) -> bool {
        false
    }

    fn commands(&self) -> &'static [&'static str] {
        &[]
    }

    fn make_completer(&self) -> Box<dyn super::complete::RemoteCompleter> {
        Box::new(NoCompleter)
    }

    #[cfg(target_os = "linux")]
    fn setattr(&self, _fh: &ShellHandle, _attrs: ShellSetAttr) -> impl Future<Output = anyhow::Result<ShellFileInfo>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    #[cfg(target_os = "linux")]
    fn statfs(&self, _fh: &ShellHandle) -> impl Future<Output = anyhow::Result<ShellFsStat>> {
        std::future::ready(Err(anyhow::anyhow!("not in this file system")))
    }

    #[cfg(target_os = "linux")]
    fn with_credential(&self, _id: &Identity, _hostname: &str) -> Self {
        Self::new(self.chunk)
    }
}
