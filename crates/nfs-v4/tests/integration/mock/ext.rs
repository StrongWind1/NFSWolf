//! The mock server's pNFS, NFSv4.2 and extended-attribute operations, and
//! delegations asked for without an open.

use super::{Ctx, OpRes, State, StateEntry, StateKind, fail};
use crate::mock::fs::Kind;
use crate::mock::k;
use crate::mock::xdr::{Args, Op, W, bit_numbers, bits};

/// Bytes per stripe unit of the file layout the server hands out.
pub const STRIPE_UNIT: u64 = 4096;
/// Data servers the file layout stripes across.
pub const DATA_SERVERS: u64 = 2;
/// The device a file layout names.
pub const FILES_DEVICE: [u8; 16] = [0xD1; 16];
/// The device a flexible-files layout names.
pub const FLEX_DEVICE: [u8; 16] = [0xFF; 16];
/// The data server a flexible-files layout uses: one past those the file
/// layout stripes across, so it holds whole files.
pub const FLEX_DATA_SERVER: u8 = DATA_SERVERS as u8;

/// The universal address data server `index` is said to be at. Tests map it
/// back to a connection.
pub fn ds_address(index: u64) -> String {
    format!("192.0.2.{}.8.1", index + 1)
}

impl State {
    pub(super) fn dispatch_ext(&mut self, ctx: &mut Ctx, name: &str, op: &Op<'_>) -> OpRes {
        match name {
            // --- delegations without an open -------------------------------
            "OP_WANT_DELEGATION" => {
                let file = self.cur_file(ctx)?;
                let clientid = ctx.clientid.expect("SEQUENCE ran first");
                let want = op.u32("wda_want") & k("OPEN4_SHARE_ACCESS_WANT_DELEG_MASK");
                let access = if want == k("OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG") { 2 } else { 1 };
                // Asking at all is saying what is wanted: no preference means any.
                let want = if want == 0 { k("OPEN4_SHARE_ACCESS_WANT_ANY_DELEG") } else { want };
                Ok(self.delegation_for(ctx, clientid, file, access, want, op.u32("wda_claim.dc_claim"), true))
            },
            "OP_GET_DIR_DELEGATION" => {
                let node = self.cur(ctx)?;
                if !node.is_dir() {
                    return fail("NFS4ERR_NOTDIR");
                }
                let (dir, verifier) = (node.id, node.change.to_be_bytes());
                if !self.knobs.dir_delegations {
                    return Ok(W::new().u32(k("GDD4_UNAVAIL")).bool(op.bool("gdda_signal_deleg_avail")).done());
                }
                let clientid = ctx.clientid.expect("SEQUENCE ran first");
                let (seqid, other) = self.new_state(b'G', StateKind::DirDeleg { node: dir, clientid });
                Ok(W::new().u32(k("GDD4_OK")).raw(&verifier).stateid(seqid, &other).bitmap(&op.bitmap("gdda_notification_types")).bitmap(&op.bitmap("gdda_child_attributes")).bitmap(&op.bitmap("gdda_dir_attributes")).done())
            },

            // --- pNFS ------------------------------------------------------
            "OP_LAYOUTGET" => self.layoutget(ctx, op),
            "OP_GETDEVICEINFO" => self.getdeviceinfo(op),
            "OP_GETDEVICELIST" => {
                let _node = self.cur(ctx)?;
                if !self.knobs.getdevicelist {
                    return fail("NFS4ERR_NOTSUPP");
                }
                let devices = [FILES_DEVICE, FLEX_DEVICE];
                let (cookie, max) = (op.u64("gdla_cookie") as usize, (op.u32("gdla_maxdevices") as usize).max(1));
                let page: Vec<_> = devices.iter().skip(cookie).take(max).collect();
                let next = cookie + page.len();
                let mut out = W::new().u64(next as u64).raw(b"devverf!").u32(page.len() as u32);
                for device in page {
                    out = out.raw(device);
                }
                Ok(out.bool(next >= devices.len()).done())
            },
            "OP_LAYOUTCOMMIT" => {
                let file = self.cur_file(ctx)?;
                let (_, other) = op.stateid("loca_stateid");
                let Some(StateEntry { kind: StateKind::Layout { node, known_size, .. }, .. }) = self.states.get_mut(&other) else {
                    return fail("NFS4ERR_BAD_STATEID");
                };
                if *node != file {
                    return fail("NFS4ERR_BAD_STATEID");
                }
                let written_to = if op.bool("loca_last_write_offset.no_newoffset") { op.u64("loca_last_write_offset.no_offset") + 1 } else { 0 };
                let grew = written_to > *known_size;
                if grew {
                    *known_size = written_to;
                }
                let body = op.bytes("loca_layoutupdate.lou_body");
                if !body.is_empty() {
                    self.reports.push(format!("LAYOUTCOMMIT layoutupdate type {} of {} bytes", op.u32("loca_layoutupdate.lou_type"), body.len()));
                }
                if !grew {
                    return Ok(W::new().bool(false).done());
                }
                if written_to > self.fs.node(file).map_or(0, |n| n.size()) {
                    self.fs.truncate(file, written_to);
                }
                Ok(W::new().bool(true).u64(written_to).done())
            },
            "OP_LAYOUTRETURN" => {
                let clientid = ctx.clientid.expect("SEQUENCE ran first");
                let kind = op.u32("lora_layoutreturn.lr_returntype");
                if kind != k("LAYOUTRETURN4_FILE") {
                    // Every layout on the file system, or every layout.
                    self.states.retain(|_, s| !matches!(&s.kind, StateKind::Layout { clientid: c, .. } if *c == clientid));
                    return Ok(W::new().bool(false).done());
                }
                let file = self.cur_file(ctx)?;
                let (seqid, other) = op.stateid("lora_layoutreturn.lr_layout.lrf_stateid");
                let body = op.bytes("lora_layoutreturn.lr_layout.lrf_body");
                if !body.is_empty() && op.u32("lora_layout_type") == k("LAYOUT4_FLEX_FILES") {
                    match Args::decode("ff_layoutreturn4", &body) {
                        Ok(report) => self.reports.push(format!("LAYOUTRETURN flex-files: {} error reports, {} statistics reports", report.count("fflr_ioerr_report"), report.count("fflr_iostats_report"))),
                        Err(e) => self.violations.push(format!("LAYOUTRETURN flex-files body is malformed: {e}")),
                    }
                }
                // A client with errors to report and no layout stateid left
                // reports them under the anonymous stateid (RFC 9737 sec. 3).
                if (seqid, other) == (0, [0; 12]) {
                    return Ok(W::new().bool(false).done());
                }
                if !matches!(self.states.get(&other).map(|s| &s.kind), Some(StateKind::Layout { node, .. }) if *node == file) {
                    return fail("NFS4ERR_BAD_STATEID");
                }
                drop(self.states.remove(&other));
                Ok(W::new().bool(false).done())
            },
            "OP_LAYOUTERROR" => {
                let _file = self.cur_file(ctx)?;
                let errors: Vec<String> = (0..op.count("lea_errors")).map(|i| format!("status {} on op {}", op.u32(&format!("lea_errors[{i}].de_status")), op.u32(&format!("lea_errors[{i}].de_opnum")))).collect();
                self.reports.push(format!("LAYOUTERROR at {}+{}: {}", op.u64("lea_offset"), op.u64("lea_length"), errors.join(", ")));
                Ok(Vec::new())
            },
            "OP_LAYOUTSTATS" => {
                let _file = self.cur_file(ctx)?;
                self.reports.push(format!("LAYOUTSTATS read {}/{} write {}/{}", op.u64("lsa_read.ii_count"), op.u64("lsa_read.ii_bytes"), op.u64("lsa_write.ii_count"), op.u64("lsa_write.ii_bytes")));
                Ok(Vec::new())
            },
            "OP_LAYOUT_WCC" => {
                let _file = self.cur_file(ctx)?;
                match Args::decode("ff_layout_wcc4", &op.bytes("lowa_body")) {
                    Ok(wcc) => self.reports.push(format!("LAYOUT_WCC for {} mirrors", wcc.count("fflw_mirrors"))),
                    Err(e) => self.violations.push(format!("LAYOUT_WCC body is malformed: {e}")),
                }
                Ok(Vec::new())
            },

            // --- NFSv4.2 ---------------------------------------------------
            "OP_ALLOCATE" | "OP_DEALLOCATE" => {
                let file = self.cur_file(ctx)?;
                let (stateid, offset, length) = if name == "OP_ALLOCATE" { (op.stateid("aa_stateid"), op.u64("aa_offset"), op.u64("aa_length")) } else { (op.stateid("da_stateid"), op.u64("da_offset"), op.u64("da_length")) };
                self.check_stateid(ctx, stateid, file, true)?;
                self.fs.set_hole(file, offset, length, name == "OP_DEALLOCATE");
                Ok(Vec::new())
            },
            "OP_SEEK" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("sa_stateid"), file, false)?;
                let (offset, want_hole) = (op.u64("sa_offset"), op.u32("sa_what") == k("NFS4_CONTENT_HOLE"));
                let size = self.fs.node(file).map_or(0, |n| n.size());
                if offset >= size {
                    return fail("NFS4ERR_NXIO");
                }
                // The first run of the wanted kind that reaches `offset`.
                let found = self.fs.runs(file).into_iter().find(|(start, len, hole)| *hole == want_hole && start + len > offset).map(|(start, _, _)| start.max(offset));
                match found {
                    Some(at) => Ok(W::new().bool(false).u64(at).done()),
                    // The end of a file is a hole; there may be no more data.
                    None if want_hole => Ok(W::new().bool(true).u64(size).done()),
                    None if self.knobs.seek_nxio => fail("NFS4ERR_NXIO"),
                    None => Ok(W::new().bool(true).u64(size).done()),
                }
            },
            "OP_READ_PLUS" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("rpa_stateid"), file, false)?;
                let (offset, count) = (op.u64("rpa_offset"), u64::from(op.u32("rpa_count")).min(self.knobs.max_read as u64));
                let size = self.fs.node(file).map_or(0, |n| n.size());
                let end = offset.saturating_add(count).min(size);
                let data = self.fs.data(file);
                let mut segments = Vec::new();
                for (start, len, hole) in self.fs.runs(file) {
                    let (from, to) = (start.max(offset), (start + len).min(end));
                    if from >= to {
                        continue;
                    }
                    segments.push(if hole {
                        // A hole is described whole, past the range asked.
                        W::new().u32(k("NFS4_CONTENT_HOLE")).u64(from).u64(start + len - from).done()
                    } else {
                        W::new().u32(k("NFS4_CONTENT_DATA")).u64(from).opaque(&data[from as usize..to as usize]).done()
                    });
                }
                let mut out = W::new().bool(end >= size).u32(segments.len() as u32);
                for segment in segments {
                    out = out.raw(&segment);
                }
                Ok(out.done())
            },
            "OP_IO_ADVISE" => {
                let _file = self.cur_file(ctx)?;
                // The server acts on the first eight hints and no others.
                let taken: Vec<u32> = bit_numbers(&op.bitmap("iaa_hints")).into_iter().filter(|h| *h < 8).collect();
                Ok(W::new().bitmap(&bits(&taken)).done())
            },
            "OP_WRITE_SAME" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("wsa_stateid"), file, true)?;
                let (offset, size, blocks) = (op.u64("wsa_adb.adb_offset"), op.u64("wsa_adb.adb_block_size"), op.u64("wsa_adb.adb_block_count"));
                let (at, pattern) = (op.u64("wsa_adb.adb_reloff_pattern"), op.bytes("wsa_adb.adb_pattern"));
                if size == 0 || at + pattern.len() as u64 > size || blocks > 4096 {
                    return fail("NFS4ERR_INVAL");
                }
                for block in 0..blocks {
                    let mut bytes = vec![0u8; size as usize];
                    bytes[at as usize..at as usize + pattern.len()].copy_from_slice(&pattern);
                    self.fs.write(file, offset + block * size, &bytes);
                }
                Ok(W::new().u32(0).u64(blocks * size).u32(k("FILE_SYNC4")).raw(&self.write_verf).done())
            },
            "OP_CLONE" | "OP_COPY" => self.copy(ctx, name, op),
            "OP_COPY_NOTIFY" => {
                let file = self.cur_file(ctx)?;
                self.check_stateid(ctx, op.stateid("cna_src_stateid"), file, false)?;
                let (seqid, other) = self.new_state(b'N', StateKind::CopyNotify { node: file });
                // A lease, the stateid for the other server to read with,
                // and where this server can be reached.
                Ok(W::new().time(90, 0).stateid(seqid, &other).u32(1).u32(k("NL4_NETADDR")).str("tcp").str("192.0.2.9.8.1").done())
            },
            "OP_OFFLOAD_STATUS" => {
                let _file = self.cur_file(ctx)?;
                let (_, other) = op.stateid("osa_stateid");
                match self.states.get(&other).map(|s| &s.kind) {
                    Some(StateKind::Copy { count, done: true, .. }) => Ok(W::new().u64(*count).u32(1).u32(0).done()),
                    Some(StateKind::Copy { .. }) => Ok(W::new().u64(0).u32(0).done()),
                    _ => fail("NFS4ERR_BAD_STATEID"),
                }
            },
            "OP_OFFLOAD_CANCEL" => {
                let _file = self.cur_file(ctx)?;
                let (_, other) = op.stateid("oca_stateid");
                match self.states.get(&other).map(|s| &s.kind) {
                    Some(StateKind::Copy { .. }) => {
                        drop(self.states.remove(&other));
                        Ok(Vec::new())
                    },
                    _ => fail("NFS4ERR_BAD_STATEID"),
                }
            },

            // --- extended attributes (RFC 8276) ----------------------------
            "OP_GETXATTR" => match self.cur(ctx)?.xattrs.get(&op.bytes("gxa_name")) {
                Some(value) => Ok(W::new().opaque(value).done()),
                None => fail("NFS4ERR_NOXATTR"),
            },
            "OP_SETXATTR" => {
                let id = self.cur(ctx)?.id;
                let (option, key, value) = (op.u32("sxa_option"), op.bytes("sxa_key"), op.bytes("sxa_value"));
                let exists = self.fs.node(id).is_some_and(|n| n.xattrs.contains_key(&key));
                if option == k("SETXATTR4_CREATE") && exists {
                    return fail("NFS4ERR_EXIST");
                }
                if option == k("SETXATTR4_REPLACE") && !exists {
                    return fail("NFS4ERR_NOXATTR");
                }
                if value.len() > 65_536 {
                    return fail("NFS4ERR_XATTR2BIG");
                }
                let before = self.change(id);
                drop(self.fs.nodes.get_mut(&id).expect("the current filehandle").xattrs.insert(key, value));
                self.fs.touch(id);
                Ok(self.cinfo(before, id).done())
            },
            "OP_REMOVEXATTR" => {
                let id = self.cur(ctx)?.id;
                let before = self.change(id);
                if self.fs.nodes.get_mut(&id).expect("the current filehandle").xattrs.remove(&op.bytes("rxa_name")).is_none() {
                    return fail("NFS4ERR_NOXATTR");
                }
                self.fs.touch(id);
                Ok(self.cinfo(before, id).done())
            },
            "OP_LISTXATTRS" => {
                let names: Vec<Vec<u8>> = self.cur(ctx)?.xattrs.keys().cloned().collect();
                let (cookie, maxcount) = (op.u64("lxa_cookie") as usize, op.u32("lxa_maxcount") as usize);
                // As many names as fit `maxcount`: the cookie, the count and
                // the end-of-list flag take 16 bytes, each name its length
                // word and padded bytes.
                let mut page = Vec::new();
                let mut used = 16;
                for name in names.iter().skip(cookie).take(self.knobs.readdir_page.max(1)) {
                    used += 4 + name.len().next_multiple_of(4);
                    if used > maxcount {
                        break;
                    }
                    page.push(name);
                }
                if page.is_empty() && cookie < names.len() {
                    return fail("NFS4ERR_TOOSMALL");
                }
                let next = cookie + page.len();
                let mut out = W::new().u64(next as u64).u32(page.len() as u32);
                for name in page {
                    out = out.opaque(name);
                }
                Ok(out.bool(next >= names.len()).done())
            },
            other => {
                // Every operation the client can send is handled above; one
                // that is not is the mock's gap, and fails the test.
                self.violations.push(format!("the mock server has no {other}"));
                fail("NFS4ERR_NOTSUPP")
            },
        }
    }

    // -----------------------------------------------------------------------
    // pNFS
    // -----------------------------------------------------------------------

    fn layoutget(&mut self, ctx: &mut Ctx, op: &Op<'_>) -> OpRes {
        let file = self.cur_file(ctx)?;
        let clientid = ctx.clientid.expect("SEQUENCE ran first");
        if !self.knobs.layouts {
            return fail("NFS4ERR_LAYOUTUNAVAILABLE");
        }
        let (layout_type, iomode) = (op.u32("loga_layout_type"), op.u32("loga_iomode"));
        if layout_type != k("LAYOUT4_NFSV4_1_FILES") && layout_type != k("LAYOUT4_FLEX_FILES") {
            return fail("NFS4ERR_UNKNOWN_LAYOUTTYPE");
        }
        if iomode == k("LAYOUTIOMODE4_ANY") || op.u64("loga_minlength") > op.u64("loga_length") {
            return fail("NFS4ERR_INVAL");
        }
        // The first LAYOUTGET for a file presents an open, lock or
        // delegation stateid; later ones the layout stateid.
        let (_, presented) = op.stateid("loga_stateid");
        let io_stateid = match self.states.get(&presented) {
            Some(StateEntry { kind: StateKind::Open { node, .. } | StateKind::Lock { node, .. } | StateKind::Deleg { node, .. }, seqid }) if *node == file => Some((*seqid, presented)),
            Some(StateEntry { kind: StateKind::Layout { node, .. }, .. }) if *node == file => None,
            _ => return fail("NFS4ERR_BAD_STATEID"),
        };
        let held = self.states.iter().find(|(_, s)| matches!(&s.kind, StateKind::Layout { node, clientid: c, .. } if (*node, *c) == (file, clientid))).map(|(other, _)| *other);
        let stateid = match held {
            Some(other) => {
                let entry = self.states.get_mut(&other).expect("found above");
                entry.seqid += 1;
                (entry.seqid, other)
            },
            None => {
                let known_size = self.fs.node(file).map_or(0, |n| n.size());
                self.new_state(b'Y', StateKind::Layout { node: file, clientid, known_size })
            },
        };

        let body = if layout_type == k("LAYOUT4_NFSV4_1_FILES") {
            // Sparse, striped across the data servers: stripe unit i is on
            // data server i mod N, at the same offset as in the file, under
            // that server's own filehandle for it.
            let util = STRIPE_UNIT as u32 | if self.knobs.commit_through_mds { k("NFL4_UFLG_COMMIT_THRU_MDS") } else { 0 };
            let mut body = W::new().raw(&FILES_DEVICE).u32(util).u32(0).u64(0).u32(DATA_SERVERS as u32);
            for index in 0..DATA_SERVERS {
                body = body.opaque(&Self::ds_fh(index as u8, file));
            }
            self.checked("nfsv4_1_file_layout4", body.done())
        } else {
            // One mirror on one data server, tightly coupled: I/O there
            // uses the stateid the metadata server gives here.
            let io = io_stateid.unwrap_or((0, [0; 12]));
            let server = W::new().raw(&FLEX_DEVICE).u32(1).stateid(io.0, &io.1).u32(1).opaque(&Self::ds_fh(FLEX_DATA_SERVER, file)).str("1000").str("1000").done();
            self.checked("ff_layout4", W::new().u64(STRIPE_UNIT).u32(1).u32(1).raw(&server).u32(0).u32(0).done())
        };
        Ok(W::new().bool(self.knobs.return_on_close).stateid(stateid.0, &stateid.1).u32(1).u64(0).u64(u64::MAX).u32(iomode).u32(layout_type).opaque(&body).done())
    }

    fn getdeviceinfo(&mut self, op: &Op<'_>) -> OpRes {
        let device = op.bytes("gdia_device_id");
        let layout_type = op.u32("gdia_layout_type");
        let netaddr = |index: u64| W::new().str("tcp").str(&ds_address(index)).done();
        let body = if device == FILES_DEVICE && layout_type == k("LAYOUT4_NFSV4_1_FILES") {
            // Stripe index i is data server i; each has one address. Padding
            // adds servers no stripe index points at.
            let servers = DATA_SERVERS + self.knobs.device_padding as u64;
            let mut body = W::new().u32(DATA_SERVERS as u32);
            for index in 0..DATA_SERVERS {
                body = body.u32(index as u32);
            }
            body = body.u32(servers as u32);
            for index in 0..servers {
                body = body.u32(1).raw(&netaddr(index));
            }
            self.checked("nfsv4_1_file_layout_ds_addr4", body.done())
        } else if device == FLEX_DEVICE && layout_type == k("LAYOUT4_FLEX_FILES") {
            // One address; NFSv4.1 with 1 MiB transfers, tightly coupled.
            self.checked("ff_device_addr4", W::new().u32(1).raw(&netaddr(u64::from(FLEX_DATA_SERVER))).u32(1).u32(4).u32(1).u32(1 << 20).u32(1 << 20).bool(true).done())
        } else {
            return fail("NFS4ERR_NOENT");
        };
        let reply = W::new().u32(layout_type).opaque(&body);
        // A device address that does not fit is not sent in part: the
        // client is told how much room it needs (RFC 8881 sec. 18.40.3).
        let maxcount = op.u32("gdia_maxcount") as usize;
        if maxcount != 0 && reply.0.len() > maxcount {
            return Err((k("NFS4ERR_TOOSMALL"), W::new().u32(reply.0.len() as u32).done()));
        }
        // Notifications of change and deletion, if asked for.
        let notify: Vec<u32> = bit_numbers(&op.bitmap("gdia_notify_types")).into_iter().filter(|n| *n == 1 || *n == 2).collect();
        Ok(reply.bitmap(&bits(&notify)).done())
    }

    /// Check a layout or device body against its RFC type before sending it.
    fn checked(&mut self, type_name: &str, body: Vec<u8>) -> Vec<u8> {
        if let Err(e) = Args::decode(type_name, &body) {
            self.violations.push(format!("the mock built a malformed {type_name}: {e}"));
        }
        body
    }

    // -----------------------------------------------------------------------
    // Copy and clone
    // -----------------------------------------------------------------------

    fn copy(&mut self, ctx: &mut Ctx, name: &str, op: &Op<'_>) -> OpRes {
        let dst = self.cur_file(ctx)?;
        let Some(src) = ctx.sfh else {
            return fail("NFS4ERR_NOFILEHANDLE");
        };
        if !matches!(self.fs.node(src).map(|n| &n.kind), Some(Kind::File { .. })) {
            return fail("NFS4ERR_INVAL");
        }
        let prefix = if name == "OP_CLONE" { "cl" } else { "ca" };
        let field = |f: &str| format!("{prefix}_{f}");
        self.check_stateid(ctx, op.stateid(&field("src_stateid")), src, false)?;
        self.check_stateid(ctx, op.stateid(&field("dst_stateid")), dst, true)?;
        let (src_offset, dst_offset) = (op.u64(&field("src_offset")), op.u64(&field("dst_offset")));
        let size = self.fs.node(src).map_or(0, |n| n.size());
        if src_offset > size {
            return fail("NFS4ERR_INVAL");
        }
        // A count of zero means to the end of the source.
        let count = match op.u64(&field("count")) {
            0 => size - src_offset,
            n => n.min(size - src_offset),
        };
        if name == "OP_CLONE" {
            self.copy_bytes(src, dst, src_offset, dst_offset, count);
            return Ok(Vec::new());
        }

        let run_in_background = self.knobs.async_copy;
        // The copy can be done consecutively, and synchronously unless it
        // runs in the background; a request that insists on what cannot be
        // done is told what can (RFC 7862 sec. 15.2.3).
        if run_in_background && op.bool("ca_synchronous") {
            return Err((k("NFS4ERR_OFFLOAD_NO_REQS"), W::new().bool(true).bool(false).done()));
        }
        if !run_in_background {
            self.copy_bytes(src, dst, src_offset, dst_offset, count);
            return Ok(W::new().u32(0).u64(count).u32(k("FILE_SYNC4")).raw(&self.write_verf).bool(true).bool(true).done());
        }
        let session = ctx.session.expect("SEQUENCE ran first");
        let (seqid, other) = self.new_state(b'C', StateKind::Copy { session, src, dst, src_offset, dst_offset, count, done: false });
        Ok(W::new().u32(1).stateid(seqid, &other).u64(0).u32(k("UNSTABLE4")).raw(&self.write_verf).bool(true).bool(false).done())
    }

    fn copy_bytes(&mut self, src: u64, dst: u64, src_offset: u64, dst_offset: u64, count: u64) {
        let (bytes, _) = self.fs.read(src, src_offset, count as usize);
        self.fs.write(dst, dst_offset, &bytes);
    }

    /// Finish every background copy, and return what `CB_OFFLOAD` should
    /// say of each: the session to call back on, the destination's
    /// filehandle, the copy stateid and the bytes copied.
    pub fn finish_copies(&mut self) -> Vec<([u8; 16], Vec<u8>, (u32, [u8; 12]), u64)> {
        let pending: Vec<_> = self
            .states
            .iter()
            .filter_map(|(other, s)| match &s.kind {
                StateKind::Copy { session, src, dst, src_offset, dst_offset, count, done: false } => Some((*other, s.seqid, *session, *src, *dst, *src_offset, *dst_offset, *count)),
                _ => None,
            })
            .collect();
        let mut finished = Vec::new();
        for (other, seqid, session, src, dst, src_offset, dst_offset, count) in pending {
            self.copy_bytes(src, dst, src_offset, dst_offset, count);
            if let Some(StateEntry { kind: StateKind::Copy { done, .. }, .. }) = self.states.get_mut(&other) {
                *done = true;
            }
            finished.push((session, Self::mds_fh(dst), (seqid, other), count));
        }
        finished
    }

    /// The delegations the server has recalled and not yet had back: the
    /// session to call back on, the file's handle, and the stateid.
    pub fn recalls(&self) -> Vec<(u64, Vec<u8>, (u32, [u8; 12]))> {
        self.states
            .iter()
            .filter_map(|(other, s)| match &s.kind {
                StateKind::Deleg { node, clientid, recalled: true, .. } => Some((*clientid, Self::mds_fh(*node), (s.seqid, *other))),
                _ => None,
            })
            .collect()
    }

    /// The session of `clientid` that has a backchannel.
    pub fn backchannel_of(&self, clientid: u64) -> Option<[u8; 16]> {
        self.sessions.iter().find(|(_, s)| s.clientid == clientid && s.back_conn.is_some()).map(|(id, _)| *id)
    }
}
