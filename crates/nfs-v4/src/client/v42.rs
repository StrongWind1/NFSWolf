//! What NFSv4.2 added to the client (RFC 7862, RFC 8276, RFC 9766): sparse
//! files, space reservation, server-side copy and clone, I/O advice,
//! layout error and statistics reporting, and extended attributes.
//!
//! Every helper here needs an NFSv4.2 session; without one it fails with
//! [`Nfs4Error::WrongMinorVersion`] and sends nothing.

use std::collections::HashSet;

use onc_rpc_client::RpcTransport;

use super::{MinorVersion, Nfs4Client, Nfs4Error, check_status, display_name, take};
use crate::attr::{bitmap_bits, bitmap_of};
use crate::ops::ArgOp;
use crate::pnfs::LayoutWccBody;
use crate::res::ResOpData;
use crate::wire::{AttrRequest, ChangeInfo4, Nfs4Status, NfsTime4, StableHow4, Stateid4, Verifier4};
use crate::wire_v41::{DeviceId4, LayoutType4, LayoutUpdate4};
use crate::wire_v42::{AppDataBlock4, CopyRequirements4, DataContent4, DeviceError4, IoInfo4, Netloc4, ReadPlusContent, SetxattrOption4, WriteResponse4};

/// Most extents [`Nfs4Client::data_extents`] will map.
const MAX_EXTENTS: usize = 65_536;

/// Most extended-attribute names [`Nfs4Client::listxattrs`] will collect.
const MAX_XATTR_NAMES: usize = 65_536;

/// Largest `maxcount` [`Nfs4Client::listxattrs`] will ask for after
/// `NFS4ERR_TOOSMALL`.
const MAX_XATTR_PAGE_BYTES: u32 = 1024 * 1024;

/// A run of a file that is all data or all hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// File offset of the first byte.
    pub offset: u64,
    /// Length in bytes.
    pub length: u64,
    /// Whether the run holds data. A hole reads as zeros and takes no
    /// space.
    pub is_data: bool,
}

/// What to copy and how (`COPY4args`, RFC 7862 sec. 15.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRequest {
    /// The source file. For a copy between servers, its filehandle on the
    /// source server.
    pub src_fh: Vec<u8>,
    /// A stateid for reading the source. For a copy between servers, the
    /// one `COPY_NOTIFY` returned.
    pub src_stateid: Stateid4,
    /// The destination file.
    pub dst_fh: Vec<u8>,
    /// A stateid for writing the destination.
    pub dst_stateid: Stateid4,
    /// Where in the source to start.
    pub src_offset: u64,
    /// Where in the destination to start.
    pub dst_offset: u64,
    /// Bytes to copy; zero means to the end of the source.
    pub count: u64,
    /// The copy must run from the start of the range to its end, so that a
    /// partial result is a prefix.
    pub consecutive: bool,
    /// The copy must finish before the server replies.
    pub synchronous: bool,
    /// Where the destination server can reach the source: empty when both
    /// files are on the server the request goes to.
    pub source_server: Vec<Netloc4>,
}

impl CopyRequest {
    /// Copy all of one file over the start of another on the same server,
    /// consecutively, letting the server answer before it has finished if
    /// it prefers.
    #[must_use]
    pub fn whole_file(src_fh: &[u8], src_stateid: Stateid4, dst_fh: &[u8], dst_stateid: Stateid4) -> Self {
        Self { src_fh: src_fh.to_vec(), src_stateid, dst_fh: dst_fh.to_vec(), dst_stateid, src_offset: 0, dst_offset: 0, count: 0, consecutive: true, synchronous: false, source_server: Vec::new() }
    }
}

/// How a COPY came out (`COPY4res`, RFC 7862 sec. 15.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// The copy finished before the reply.
    Done {
        /// Bytes copied.
        count: u64,
        /// How durably they were written.
        committed: StableHow4,
        /// The destination's write verifier, as for WRITE.
        writeverf: Verifier4,
        /// Requirements the server actually satisfied (`cr_requirements`).
        requirements: CopyRequirements4,
    },
    /// The server is copying in the background.
    ///
    /// It reports the result with `CB_OFFLOAD` on the backchannel, and
    /// answers [`offload_status`](Nfs4Client::offload_status) for
    /// `copy_stateid` until then.
    Started {
        /// Names the copy in `CB_OFFLOAD`, `OFFLOAD_STATUS` and
        /// `OFFLOAD_CANCEL`.
        copy_stateid: Stateid4,
        /// Bytes already copied synchronously before returning (usually 0).
        count: u64,
        /// Durability of any synchronously copied bytes.
        committed: StableHow4,
        /// Destination write verifier.
        writeverf: Verifier4,
        /// Requirements the server committed to (`cr_requirements`).
        requirements: CopyRequirements4,
    },
    /// The server cannot copy the way the request insisted
    /// (`NFS4ERR_OFFLOAD_NO_REQS`), and says which requirements it could
    /// meet. Nothing was copied; ask again with those.
    Unmet(CopyRequirements4),
}

/// What `COPY_NOTIFY` returned (`COPY_NOTIFY4resok`, RFC 7862 sec. 15.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyNotifyReply {
    /// How long the source server will honour the stateid without a copy
    /// starting.
    pub lease_time: NfsTime4,
    /// The stateid the destination server presents to read the source.
    pub stateid: Stateid4,
    /// Where the destination server can reach the source.
    pub source_server: Vec<Netloc4>,
}

/// What LAYOUTSTATS reports (`LAYOUTSTATS4args`, RFC 7862 sec. 15.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutStatsRequest {
    /// First byte of the range the statistics cover.
    pub offset: u64,
    /// Length of the range.
    pub length: u64,
    /// The layout stateid.
    pub stateid: Stateid4,
    /// Reads done through the layout.
    pub read: IoInfo4,
    /// Writes done through the layout.
    pub write: IoInfo4,
    /// The device the I/O went to.
    pub deviceid: DeviceId4,
    /// Layout-type-specific statistics.
    pub layoutupdate: LayoutUpdate4,
}

impl<T: RpcTransport> Nfs4Client<T> {
    // -----------------------------------------------------------------------
    // Sparse files
    // -----------------------------------------------------------------------

    /// `READ_PLUS` -- read, with holes reported as holes instead of as
    /// zeros (RFC 7862 sec. 15.10).
    ///
    /// Returns `(segments, eof)`, the segments in ascending offset order.
    /// A hole may extend past the range asked for.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn read_plus(&self, fh: &[u8], stateid: Stateid4, offset: u64, count: u32) -> Result<(Vec<ReadPlusContent>, bool), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::ReadPlus { stateid, offset, count }]).await?;
        match take(&mut res, 1) {
            ResOpData::ReadPlus { eof, contents } => Ok((contents, eof)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Read with `READ_PLUS` and return the bytes as READ would: holes
    /// filled with zeros, at most `count` bytes.
    ///
    /// Returns `(data, eof)`. What a hole saves is the transfer, not the
    /// memory: the zeros are materialised here.
    ///
    /// The server is untrusted. Segments are taken only while they follow
    /// one another without gap or overlap from `offset`; the first that
    /// does not ends the data, and `eof` is then false so that the caller
    /// asks again from where the data stopped.
    ///
    /// # Errors
    ///
    /// As [`read_plus`](Self::read_plus).
    pub async fn read_sparse(&self, fh: &[u8], stateid: Stateid4, offset: u64, count: u32) -> Result<(Vec<u8>, bool), Nfs4Error<T::Error>> {
        let (segments, eof) = self.read_plus(fh, stateid, offset, count).await?;
        let (data, complete) = flatten_segments(&segments, offset, count as usize);
        Ok((data, eof && complete))
    }

    /// `SEEK` -- the next data or the next hole at or after `offset`
    /// (RFC 7862 sec. 15.11).
    ///
    /// Returns `(eof, offset)`: where it is, or `eof` when there is none
    /// before the end of the file.
    ///
    /// # Errors
    ///
    /// `NFS4ERR_NXIO` when `offset` is at or past the end of the file;
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn seek(&self, fh: &[u8], stateid: Stateid4, offset: u64, what: DataContent4) -> Result<(bool, u64), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Seek { stateid, offset, what }]).await?;
        match take(&mut res, 1) {
            ResOpData::SeekRes { eof, offset } => Ok((eof, offset)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Map a file's data and holes with SEEK.
    ///
    /// Returns the extents in order, covering the file from its start to
    /// its size as GETATTR reports it. Stops early, with the extents found
    /// so far, at 65,536 extents or when the server's answers stop making
    /// progress: the server is untrusted, and each extent costs two round
    /// trips.
    ///
    /// # Errors
    ///
    /// As [`seek`](Self::seek).
    pub async fn data_extents(&self, fh: &[u8], stateid: Stateid4) -> Result<Vec<Extent>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let size = self.getattr_request(fh, AttrRequest::of(&[crate::attr::FATTR4_SIZE])).await?.size.unwrap_or(0);
        let mut extents = Vec::new();
        let mut pos = 0u64;
        while pos < size && extents.len() < MAX_EXTENTS {
            // Where the next data starts. A server may say "none" either
            // way: eof, or NFS4ERR_NXIO as Linux does.
            let data_start = match self.seek(fh, stateid, pos, DataContent4::Data).await {
                Ok((false, at)) if at < size => at.max(pos),
                Ok(_) | Err(Nfs4Error::Status(Nfs4Status::Nxio)) => size,
                Err(e) => return Err(e),
            };
            if data_start > pos {
                extents.push(Extent { offset: pos, length: data_start - pos, is_data: false });
            }
            if data_start >= size {
                break;
            }
            // Where that data ends. When sr_eof is true (RFC 7862 sec. 15.11.3),
            // sr_offset is undefined and data runs to EOF.
            let data_end = match self.seek(fh, stateid, data_start, DataContent4::Hole).await {
                Ok((true, _)) | Err(Nfs4Error::Status(Nfs4Status::Nxio)) => size,
                Ok((false, at)) => at.min(size),
                Err(e) => return Err(e),
            };
            if data_end <= data_start {
                // Data that ends where it starts: the answers contradict
                // each other, and following them would loop.
                break;
            }
            extents.push(Extent { offset: data_start, length: data_end - data_start, is_data: true });
            pos = data_end;
        }
        Ok(extents)
    }

    // -----------------------------------------------------------------------
    // Space reservation
    // -----------------------------------------------------------------------

    /// `ALLOCATE` -- reserve space for a range, so later writes to it
    /// cannot fail for lack of space (RFC 7862 sec. 15.1).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn allocate(&self, fh: &[u8], stateid: Stateid4, offset: u64, length: u64) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Allocate { stateid, offset, length }]).await.map(drop)
    }

    /// `DEALLOCATE` -- punch a hole: free a range's space and make it read
    /// as zeros (RFC 7862 sec. 15.4).
    ///
    /// # Errors
    ///
    /// As [`allocate`](Self::allocate).
    pub async fn deallocate(&self, fh: &[u8], stateid: Stateid4, offset: u64, length: u64) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Deallocate { stateid, offset, length }]).await.map(drop)
    }

    /// `WRITE_SAME` -- write one pattern block over a run of blocks
    /// (RFC 7862 sec. 15.12).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn write_same(&self, fh: &[u8], stateid: Stateid4, stable: StableHow4, adb: AppDataBlock4) -> Result<WriteResponse4, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::WriteSame { stateid, stable, adb }]).await?;
        match take(&mut res, 1) {
            ResOpData::WriteSameRes { response } => Ok(response),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    // -----------------------------------------------------------------------
    // Server-side copy and clone
    // -----------------------------------------------------------------------

    /// `COPY` -- have the server copy a range from one file to another,
    /// without the data passing through the client (RFC 7862 sec. 15.2).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    /// A server that cannot meet the request's requirements is not an
    /// error: see [`CopyOutcome::Unmet`].
    pub async fn copy(&self, request: CopyRequest) -> Result<CopyOutcome, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let CopyRequest { src_fh, src_stateid, dst_fh, dst_stateid, src_offset, dst_offset, count, consecutive, synchronous, source_server } = request;
        let ops = vec![ArgOp::Putfh(src_fh), ArgOp::Savefh, ArgOp::Putfh(dst_fh), ArgOp::Copy { src_stateid, dst_stateid, src_offset, dst_offset, count, consecutive, synchronous, source_server }];
        let mut res = self.compound(ops).await?;
        match take(&mut res, 3) {
            ResOpData::CopyRes { response, requirements } if res.status == 0 => Ok(match response.callback_id {
                Some(copy_stateid) => CopyOutcome::Started { copy_stateid, count: response.count, committed: response.committed, writeverf: response.writeverf, requirements },
                None => CopyOutcome::Done { count: response.count, committed: response.committed, writeverf: response.writeverf, requirements },
            }),
            ResOpData::CopyRequirements(could) if res.nfs_status() == Nfs4Status::OffloadNoReqs => Ok(CopyOutcome::Unmet(could)),
            _ => {
                check_status(res.status)?;
                Err(Nfs4Error::MissingResult)
            },
        }
    }

    /// `COPY_NOTIFY` -- tell the source server that another server is
    /// about to copy a file from it, and get the stateid that server will
    /// present (RFC 7862 sec. 15.3).
    ///
    /// The first step of a copy between servers; the reply's stateid and
    /// addresses go into the [`CopyRequest`] sent to the destination.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn copy_notify(&self, src_fh: &[u8], src_stateid: Stateid4, destination_server: Netloc4) -> Result<CopyNotifyReply, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(src_fh.to_vec()), ArgOp::CopyNotify { src_stateid, destination_server }]).await?;
        match take(&mut res, 1) {
            ResOpData::CopyNotify { lease_time, stateid, source_server } => Ok(CopyNotifyReply { lease_time, stateid, source_server }),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `OFFLOAD_STATUS` -- how far a background copy has got (RFC 7862
    /// sec. 15.9).
    ///
    /// Returns the bytes copied so far and, once the copy has ended, the
    /// status it ended with.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn offload_status(&self, dst_fh: &[u8], copy_stateid: Stateid4) -> Result<(u64, Option<Nfs4Status>), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(dst_fh.to_vec()), ArgOp::OffloadStatus { stateid: copy_stateid }]).await?;
        match take(&mut res, 1) {
            ResOpData::OffloadStatus { count, complete } => Ok((count, complete.map(Nfs4Status::from_u32))),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `OFFLOAD_CANCEL` -- cancel an asynchronous offload operation (`COPY`,
    /// `WRITE_SAME`, or `COPY_NOTIFY`, RFC 7862 sec. 15.8).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn offload_cancel(&self, dst_fh: &[u8], copy_stateid: Stateid4) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(dst_fh.to_vec()), ArgOp::OffloadCancel { stateid: copy_stateid }]).await.map(drop)
    }

    /// `CLONE` -- make a range of one file share its blocks with a range of
    /// another on the same file system (RFC 7862 sec. 15.13).
    ///
    /// Unlike COPY this is atomic and copies nothing: it needs a file
    /// system that can share blocks, and fails with `NFS4ERR_NOTSUPP` on
    /// one that cannot. A `count` of zero means to the end of the source.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn clone_range(&self, src_fh: &[u8], src_stateid: Stateid4, dst_fh: &[u8], dst_stateid: Stateid4, src_offset: u64, dst_offset: u64, count: u64) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(src_fh.to_vec()), ArgOp::Savefh, ArgOp::Putfh(dst_fh.to_vec()), ArgOp::Clone { src_stateid, dst_stateid, src_offset, dst_offset, count }]).await.map(drop)
    }

    // -----------------------------------------------------------------------
    // Advice and reporting
    // -----------------------------------------------------------------------

    /// `IO_ADVISE` -- tell the server how a range will be accessed
    /// (RFC 7862 sec. 15.5).
    ///
    /// `hints` are `IO_ADVISE4_*` numbers. Returns the ones the server will
    /// act on.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn io_advise(&self, fh: &[u8], stateid: Stateid4, offset: u64, count: u64, hints: &[u32]) -> Result<Vec<u32>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::IoAdvise { stateid, offset, count, hints: bitmap_of(hints) }]).await?;
        match take(&mut res, 1) {
            ResOpData::IoAdvise { hints } => Ok(bitmap_bits(&hints).collect()),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `LAYOUTERROR` -- report errors met doing I/O through a layout
    /// (RFC 7862 sec. 15.6).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn layouterror(&self, fh: &[u8], offset: u64, length: u64, stateid: Stateid4, errors: Vec<DeviceError4>) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Layouterror { offset, length, stateid, errors }]).await.map(drop)
    }

    /// `LAYOUTSTATS` -- report how much I/O went through a layout
    /// (RFC 7862 sec. 15.7).
    ///
    /// # Errors
    ///
    /// As [`layouterror`](Self::layouterror).
    pub async fn layoutstats(&self, fh: &[u8], request: LayoutStatsRequest) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let LayoutStatsRequest { offset, length, stateid, read, write, deviceid, layoutupdate } = request;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Layoutstats { offset, length, stateid, read, write, deviceid, layoutupdate }]).await.map(drop)
    }

    /// `LAYOUT_WCC` -- give the metadata server the attributes the data
    /// servers returned around the client's I/O, so it need not ask them
    /// itself (RFC 9766 sec. 3).
    ///
    /// `body` is the layout type's own encoding; for flexible files,
    /// [`FfLayoutWcc4::encode_body`](crate::pnfs::flexfiles::FfLayoutWcc4::encode_body),
    /// or use [`layout_wcc_body`](Self::layout_wcc_body).
    ///
    /// # Errors
    ///
    /// As [`layouterror`](Self::layouterror).
    pub async fn layout_wcc(&self, fh: &[u8], stateid: Stateid4, layout_type: LayoutType4, body: Vec<u8>) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::LayoutWcc { stateid, layout_type, body }]).await.map(drop)
    }

    /// Typed wrapper over [`layout_wcc`](Self::layout_wcc) encoding a
    /// [`LayoutWccBody`].
    ///
    /// # Errors
    ///
    /// As [`layout_wcc`](Self::layout_wcc), plus `Nfs4Error::Xdr` on encoding
    /// failure.
    pub async fn layout_wcc_body(&self, fh: &[u8], stateid: Stateid4, body: &LayoutWccBody) -> Result<(), Nfs4Error<T::Error>> {
        let encoded = body.encode().map_err(Nfs4Error::Xdr)?;
        self.layout_wcc(fh, stateid, body.layout_type(), encoded).await
    }

    // -----------------------------------------------------------------------
    // Extended attributes (RFC 8276)
    // -----------------------------------------------------------------------

    /// `GETXATTR` -- the value of an extended attribute (RFC 8276
    /// sec. 8.4.1).
    ///
    /// `name` is the attribute's name without the `user.` prefix: the
    /// protocol carries user attributes only, and the prefix is not sent.
    /// It goes out as the bytes given: `xattrkey4` is a `component4`,
    /// handled as file names are and never interpreted (RFC 8276 sec. 8.1).
    ///
    /// # Errors
    ///
    /// `NFS4ERR_NOXATTR` when the file has no such attribute;
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn getxattr(&self, fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Getxattr { name: name.as_ref().to_vec() }]).await?;
        match take(&mut res, 1) {
            ResOpData::Getxattr(value) => Ok(value),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `SETXATTR` -- set an extended attribute (RFC 8276 sec. 8.4.2).
    ///
    /// `option` says whether the attribute must be new, must exist, or may
    /// be either. Returns the file's change info.
    ///
    /// # Errors
    ///
    /// `NFS4ERR_EXIST` or `NFS4ERR_NOXATTR` when `option` is not met and
    /// `NFS4ERR_XATTR2BIG` when the value is too large;
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn setxattr(&self, fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized), value: &[u8], option: SetxattrOption4) -> Result<ChangeInfo4, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Setxattr { option, key: name.as_ref().to_vec(), value: value.to_vec() }]).await?;
        match take(&mut res, 1) {
            ResOpData::ChangeInfo(cinfo) => Ok(cinfo),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `REMOVEXATTR` -- remove an extended attribute (RFC 8276
    /// sec. 8.4.4). Returns the file's change info.
    ///
    /// # Errors
    ///
    /// As [`getxattr`](Self::getxattr).
    pub async fn removexattr(&self, fh: &[u8], name: &(impl AsRef<[u8]> + ?Sized)) -> Result<ChangeInfo4, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Removexattr { name: name.as_ref().to_vec() }]).await?;
        match take(&mut res, 1) {
            ResOpData::ChangeInfo(cinfo) => Ok(cinfo),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `LISTXATTRS` -- one page of a file's extended attribute names
    /// (RFC 8276 sec. 8.4.3), for display.
    ///
    /// Returns `(names, cookie, eof)`; pass the cookie back for the next
    /// page. `maxcount` bounds the reply in bytes. A name that is not UTF-8
    /// has its invalid bytes replaced; use
    /// [`listxattrs_page_raw`](Self::listxattrs_page_raw) to get the names
    /// as sent.
    ///
    /// # Errors
    ///
    /// `NFS4ERR_TOOSMALL` when `maxcount` cannot hold even one name;
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn listxattrs_page(&self, fh: &[u8], cookie: u64, maxcount: u32) -> Result<(Vec<String>, u64, bool), Nfs4Error<T::Error>> {
        let (names, cookie, eof) = self.listxattrs_page_raw(fh, cookie, maxcount).await?;
        Ok((names.iter().map(|name| display_name(name)).collect(), cookie, eof))
    }

    /// `LISTXATTRS` -- one page of a file's extended attribute names, each
    /// as the bytes the server sent: the names to pass back to
    /// [`getxattr`](Self::getxattr) or [`removexattr`](Self::removexattr).
    ///
    /// # Errors
    ///
    /// As [`listxattrs_page`](Self::listxattrs_page).
    pub async fn listxattrs_page_raw(&self, fh: &[u8], cookie: u64, maxcount: u32) -> Result<(Vec<Vec<u8>>, u64, bool), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Listxattrs { cookie, maxcount }]).await?;
        match take(&mut res, 1) {
            ResOpData::Listxattrs { cookie, names, eof } => Ok((names, cookie, eof)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Every extended attribute name of a file, for display:
    /// [`listxattrs_page`](Self::listxattrs_page) to the end.
    ///
    /// A name that is not UTF-8 has its invalid bytes replaced; use
    /// [`listxattrs_raw`](Self::listxattrs_raw) to get the names as sent.
    ///
    /// # Errors
    ///
    /// As [`listxattrs_page`](Self::listxattrs_page).
    pub async fn listxattrs(&self, fh: &[u8]) -> Result<Vec<String>, Nfs4Error<T::Error>> {
        Ok(self.listxattrs_raw(fh).await?.iter().map(|name| display_name(name)).collect())
    }

    /// Every extended attribute name of a file, each as the bytes the
    /// server sent: [`listxattrs_page_raw`](Self::listxattrs_page_raw) to
    /// the end.
    ///
    /// If the server answers `NFS4ERR_TOOSMALL`, `maxcount` is doubled up to
    /// 1 MiB. The server is untrusted, so the end-of-list flag is not the
    /// only exit: the listing also stops on an empty page, on a zero or
    /// repeated cookie (RFC 8276 sec. 8.4.3.3), and after 65,536 names.
    ///
    /// # Errors
    ///
    /// As [`listxattrs_page`](Self::listxattrs_page).
    pub async fn listxattrs_raw(&self, fh: &[u8]) -> Result<Vec<Vec<u8>>, Nfs4Error<T::Error>> {
        let mut all = Vec::new();
        let mut cookie = 0u64;
        let mut maxcount = 8192u32;
        let mut seen_cookies: HashSet<u64> = HashSet::new();
        loop {
            let (page, next, eof) = match self.listxattrs_page_raw(fh, cookie, maxcount).await {
                Ok(ok) => ok,
                Err(Nfs4Error::Status(Nfs4Status::TooSmall)) if maxcount < MAX_XATTR_PAGE_BYTES => {
                    maxcount = maxcount.saturating_mul(2).min(MAX_XATTR_PAGE_BYTES);
                    continue;
                },
                Err(e) => return Err(e),
            };
            let empty = page.is_empty();
            all.extend(page);
            if eof || empty || next == 0 || !seen_cookies.insert(next) || all.len() >= MAX_XATTR_NAMES {
                all.truncate(MAX_XATTR_NAMES);
                return Ok(all);
            }
            cookie = next;
        }
    }
}

/// Lay `READ_PLUS` segments end to end from `offset`, holes as zeros, up to
/// `limit` bytes.
///
/// Returns the bytes and whether every segment was taken whole. Per RFC 7862
/// sec. 6.2.1 & 15.10.3, a leading hole may begin before `offset` as long as
/// it covers `offset`; any subsequent segment that does not start where the
/// previous one ended, or one of a kind this client does not know, ends the
/// data: what follows it cannot be placed.
fn flatten_segments(segments: &[ReadPlusContent], offset: u64, limit: usize) -> (Vec<u8>, bool) {
    let mut out: Vec<u8> = Vec::new();
    for segment in segments {
        let cursor = offset.saturating_add(out.len() as u64);
        let room = limit - out.len();
        match segment {
            ReadPlusContent::Data { offset: at, data } if *at == cursor => {
                out.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(data));
                if data.len() > room {
                    return (out, false);
                }
            },
            ReadPlusContent::Hole { offset: at, length } if *at == cursor => {
                // The length is the server's; the limit is what bounds the
                // allocation.
                let fill = usize::try_from(*length).map_or(room, |len| len.min(room));
                out.resize(out.len() + fill, 0);
                if fill as u64 != *length {
                    return (out, false);
                }
            },
            // RFC 7862 sec. 15.10.3: a leading hole may start before `offset`
            // if the hole encloses `offset` (e.g. a block-aligned hole).
            ReadPlusContent::Hole { offset: at, length } if out.is_empty() && *at < cursor && at.saturating_add(*length) > cursor => {
                let remaining = at.saturating_add(*length) - cursor;
                let fill = usize::try_from(remaining).map_or(room, |len| len.min(room));
                out.resize(out.len() + fill, 0);
                if fill as u64 != remaining {
                    return (out, false);
                }
            },
            _ => return (out, false),
        }
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(offset: u64, bytes: &[u8]) -> ReadPlusContent {
        ReadPlusContent::Data { offset, data: bytes.to_vec() }
    }

    const fn hole(offset: u64, length: u64) -> ReadPlusContent {
        ReadPlusContent::Hole { offset, length }
    }

    #[test]
    fn segments_are_laid_end_to_end_with_holes_as_zeros() {
        let (out, complete) = flatten_segments(&[data(100, b"ab"), hole(102, 3), data(105, b"c")], 100, 64);
        assert_eq!(out, b"ab\0\0\0c");
        assert!(complete);
        assert_eq!(flatten_segments(&[], 0, 64), (Vec::new(), true));
    }

    /// A hole reaching past what was asked for is cut at the limit, and the
    /// caller is told there is more.
    #[test]
    fn a_hole_cannot_allocate_past_the_limit() {
        let (out, complete) = flatten_segments(&[data(0, b"xy"), hole(2, u64::MAX - 2)], 0, 8);
        assert_eq!(out, b"xy\0\0\0\0\0\0");
        assert!(!complete);
    }

    #[test]
    fn data_past_the_limit_is_cut() {
        let (out, complete) = flatten_segments(&[data(0, b"abcdef")], 0, 4);
        assert_eq!(out, b"abcd");
        assert!(!complete);
        // Exactly full is still complete.
        assert_eq!(flatten_segments(&[data(0, b"abcd")], 0, 4), (b"abcd".to_vec(), true));
    }

    /// A gap, an overlap, a segment before the offset asked for, or an
    /// unknown kind ends the data where it is still known to be right.
    #[test]
    fn a_segment_out_of_place_ends_the_data() {
        for bad in [data(5, b"z"), data(1, b"z"), hole(9, 1), ReadPlusContent::Other(7)] {
            let (out, complete) = flatten_segments(&[data(0, b"ab"), bad.clone(), data(3, b"c")], 0, 64);
            assert_eq!(out, b"ab", "{bad:?}");
            assert!(!complete, "{bad:?}");
        }
        let (out, complete) = flatten_segments(&[data(7, b"late")], 0, 64);
        assert!(out.is_empty() && !complete);
    }

    /// RFC 7862 sec. 6.2.1 & 15.10.3: a leading hole may start before `offset`
    /// when the hole encloses `offset` (e.g. a block-aligned hole).
    #[test]
    fn leading_hole_starting_before_offset_is_trimmed_to_offset() {
        let (out, complete) = flatten_segments(&[hole(0, 105), data(105, b"xy")], 100, 64);
        assert_eq!(out, b"\0\0\0\0\0xy");
        assert!(complete);
        // Leading hole extending past offset + limit is capped at limit.
        let (out, complete) = flatten_segments(&[hole(0, 4096)], 100, 8);
        assert_eq!(out, vec![0; 8]);
        assert!(!complete);
        // A hole ending before offset does not cover offset and stops.
        let (out, complete) = flatten_segments(&[hole(0, 50)], 100, 8);
        assert!(out.is_empty() && !complete);
    }
}
