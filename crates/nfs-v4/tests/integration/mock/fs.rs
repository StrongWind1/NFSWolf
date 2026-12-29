//! The mock server's file system: a tree in memory.
//!
//! Names and link targets are bytes. The mock is what RFC 7530 sec. 12.3
//! calls a UTF-8-unaware server: it keeps a name as it arrived and matches
//! names octet by octet (sec. 12.8), and it treats a link's contents as
//! opaque (sec. 12.4). A name that is not UTF-8 is as good as any other.

use std::collections::{BTreeMap, HashMap};

/// What a node is.
#[derive(Debug, Clone)]
pub enum Kind {
    Dir(BTreeMap<Vec<u8>, u64>),
    /// A regular file. `hole[i]` says byte `i` was never written or was
    /// deallocated: it reads as zero and takes no space.
    File {
        data: Vec<u8>,
        hole: Vec<bool>,
    },
    Symlink(Vec<u8>),
    /// A device, FIFO or socket: its `nfs_ftype4` and device numbers.
    Special(u32, (u32, u32)),
}

#[derive(Debug, Clone)]
pub struct Node {
    pub id: u64,
    pub parent: u64,
    pub kind: Kind,
    pub mode: u32,
    pub owner: String,
    pub group: String,
    pub nlink: u32,
    pub change: u64,
    pub mtime: (i64, u32),
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The verifier an exclusive create stored (RFC 7530 sec. 16.16.5).
    pub create_verf: Option<[u8; 8]>,
}

impl Node {
    /// The `nfs_ftype4` of the node (RFC 7530 sec. 3.3.13).
    pub fn ftype(&self) -> u32 {
        match &self.kind {
            Kind::File { .. } => 1,
            Kind::Dir(_) => 2,
            Kind::Symlink(_) => 5,
            Kind::Special(t, _) => *t,
        }
    }

    pub fn size(&self) -> u64 {
        match &self.kind {
            Kind::File { data, .. } => data.len() as u64,
            Kind::Symlink(target) => target.len() as u64,
            Kind::Dir(_) | Kind::Special(..) => 4096,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }

    pub fn is_file(&self) -> bool {
        matches!(self.kind, Kind::File { .. })
    }

    /// Bytes of the file that hold data, for `space_used`.
    pub fn space_used(&self) -> u64 {
        match &self.kind {
            Kind::File { hole, .. } => hole.iter().filter(|h| !**h).count() as u64,
            _ => self.size(),
        }
    }
}

/// A file system: nodes by number, node 1 the root.
#[derive(Debug, Clone)]
pub struct Fs {
    pub nodes: HashMap<u64, Node>,
    next: u64,
    /// Ticks once for every change, so each change is distinguishable.
    clock: u64,
}

pub const ROOT: u64 = 1;

impl Default for Fs {
    fn default() -> Self {
        Self::new()
    }
}

impl Fs {
    /// An empty file system: a root directory.
    pub fn new() -> Self {
        let mut fs = Self { nodes: HashMap::new(), next: ROOT, clock: 0 };
        let _root = fs.insert(ROOT, Kind::Dir(BTreeMap::new()), 0o755);
        fs
    }

    fn insert(&mut self, parent: u64, kind: Kind, mode: u32) -> u64 {
        let id = self.next;
        self.next += 1;
        self.clock += 1;
        let nlink = if matches!(kind, Kind::Dir(_)) { 2 } else { 1 };
        drop(self.nodes.insert(id, Node { id, parent, kind, mode, owner: "0".into(), group: "0".into(), nlink, change: self.clock, mtime: (1_700_000_000 + self.clock as i64, 0), xattrs: BTreeMap::new(), create_verf: None }));
        id
    }

    pub fn node(&self, id: u64) -> Option<&Node> {
        self.nodes.get(&id)
    }

    /// Mark `id` changed now.
    pub fn touch(&mut self, id: u64) {
        self.clock += 1;
        let clock = self.clock;
        if let Some(n) = self.nodes.get_mut(&id) {
            n.change = clock;
            n.mtime = (1_700_000_000 + clock as i64, 0);
        }
    }

    pub fn lookup(&self, dir: u64, name: impl AsRef<[u8]>) -> Option<u64> {
        match &self.node(dir)?.kind {
            Kind::Dir(children) => children.get(name.as_ref()).copied(),
            _ => None,
        }
    }

    pub fn children(&self, dir: u64) -> Vec<(Vec<u8>, u64)> {
        match self.node(dir).map(|n| &n.kind) {
            Some(Kind::Dir(children)) => children.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            _ => Vec::new(),
        }
    }

    /// Add a node named `name` to `dir`. The caller has checked the name is
    /// free and `dir` is a directory.
    pub fn add(&mut self, dir: u64, name: impl AsRef<[u8]>, kind: Kind, mode: u32) -> u64 {
        let id = self.insert(dir, kind, mode);
        if let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&dir) {
            let _ = children.insert(name.as_ref().to_vec(), id);
        }
        self.touch(dir);
        id
    }

    pub fn add_file(&mut self, dir: u64, name: impl AsRef<[u8]>, data: &[u8]) -> u64 {
        self.add(dir, name, Kind::File { data: data.to_vec(), hole: vec![false; data.len()] }, 0o644)
    }

    pub fn add_dir(&mut self, dir: u64, name: impl AsRef<[u8]>) -> u64 {
        self.add(dir, name, Kind::Dir(BTreeMap::new()), 0o755)
    }

    /// Take `name` out of `dir`; the node goes when its last name does.
    pub fn unlink(&mut self, dir: u64, name: impl AsRef<[u8]>) -> Option<u64> {
        let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&dir) else {
            return None;
        };
        let id = children.remove(name.as_ref())?;
        self.touch(dir);
        let gone = self.nodes.get_mut(&id).is_some_and(|n| {
            n.nlink = n.nlink.saturating_sub(1);
            n.nlink == 0 || n.is_dir()
        });
        if gone {
            drop(self.nodes.remove(&id));
        }
        Some(id)
    }

    /// Give `id` another name.
    pub fn link(&mut self, id: u64, dir: u64, name: impl AsRef<[u8]>) {
        if let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&dir) {
            let _ = children.insert(name.as_ref().to_vec(), id);
        }
        if let Some(n) = self.nodes.get_mut(&id) {
            n.nlink += 1;
        }
        self.touch(dir);
        self.touch(id);
    }

    pub fn rename(&mut self, from_dir: u64, from: impl AsRef<[u8]>, to_dir: u64, to: impl AsRef<[u8]>) -> bool {
        let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&from_dir) else {
            return false;
        };
        let Some(id) = children.remove(from.as_ref()) else {
            return false;
        };
        if let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&to_dir) {
            let _ = children.insert(to.as_ref().to_vec(), id);
        }
        if let Some(n) = self.nodes.get_mut(&id) {
            n.parent = to_dir;
        }
        self.touch(from_dir);
        self.touch(to_dir);
        true
    }

    /// The bytes of `[offset, offset + count)` that exist, and whether the
    /// read reached the end of the file.
    pub fn read(&self, id: u64, offset: u64, count: usize) -> (Vec<u8>, bool) {
        let Some(Node { kind: Kind::File { data, .. }, .. }) = self.node(id) else {
            return (Vec::new(), true);
        };
        let start = (offset as usize).min(data.len());
        let end = start.saturating_add(count).min(data.len());
        (data[start..end].to_vec(), end == data.len())
    }

    /// Write `bytes` at `offset`, extending the file with a hole if the
    /// write starts past its end.
    pub fn write(&mut self, id: u64, offset: u64, bytes: &[u8]) {
        if let Some(Node { kind: Kind::File { data, hole }, .. }) = self.nodes.get_mut(&id) {
            let start = offset as usize;
            let end = start + bytes.len();
            if data.len() < end {
                let old = data.len();
                data.resize(end, 0);
                hole.resize(end, false);
                hole[old.min(start)..start].fill(true);
            }
            data[start..end].copy_from_slice(bytes);
            hole[start..end].fill(false);
        }
        self.touch(id);
    }

    /// Set the file's size, extending with a hole.
    pub fn truncate(&mut self, id: u64, size: u64) {
        if let Some(Node { kind: Kind::File { data, hole }, .. }) = self.nodes.get_mut(&id) {
            data.resize(size as usize, 0);
            hole.resize(size as usize, true);
        }
        self.touch(id);
    }

    /// Make `[offset, offset + length)` a hole, or data, without changing
    /// the file's size beyond what ALLOCATE does (it extends).
    pub fn set_hole(&mut self, id: u64, offset: u64, length: u64, is_hole: bool) {
        if let Some(Node { kind: Kind::File { data, hole }, .. }) = self.nodes.get_mut(&id) {
            let start = offset as usize;
            let mut end = start.saturating_add(length as usize);
            if is_hole {
                end = end.min(data.len());
            } else if data.len() < end {
                let old = data.len();
                data.resize(end, 0);
                hole.resize(end, true);
                hole[old..start.max(old)].fill(true);
            }
            if start < end {
                if is_hole {
                    data[start..end].fill(0);
                }
                hole[start..end].fill(is_hole);
            }
        }
        self.touch(id);
    }

    /// The file as runs of data and hole: `(offset, length, is_hole)`.
    pub fn runs(&self, id: u64) -> Vec<(u64, u64, bool)> {
        let Some(Node { kind: Kind::File { hole, .. }, .. }) = self.node(id) else {
            return Vec::new();
        };
        let mut runs: Vec<(u64, u64, bool)> = Vec::new();
        for (i, &h) in hole.iter().enumerate() {
            match runs.last_mut() {
                Some((_, len, kind)) if *kind == h => *len += 1,
                _ => runs.push((i as u64, 1, h)),
            }
        }
        runs
    }

    pub fn data(&self, id: u64) -> Vec<u8> {
        match self.node(id).map(|n| &n.kind) {
            Some(Kind::File { data, .. }) => data.clone(),
            _ => Vec::new(),
        }
    }

    /// Resolve a path of names from the root.
    pub fn resolve(&self, path: &[impl AsRef<[u8]>]) -> Option<u64> {
        path.iter().try_fold(ROOT, |dir, name| self.lookup(dir, name))
    }
}
