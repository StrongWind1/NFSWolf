//! What NFSv4.1 added to the client (RFC 8881): stateid management,
//! security negotiation by filehandle, delegations without an open, and
//! parallel NFS -- layouts and the devices they name.
//!
//! Every helper here needs a session; without one it fails with
//! [`Nfs4Error::WrongMinorVersion`] and sends nothing.
//!
//! # Parallel NFS
//!
//! The metadata server hands out layouts
//! ([`layoutget`](Nfs4Client::layoutget)) that say where a file's bytes
//! live, and describes the devices those layouts name
//! ([`device`](Nfs4Client::device)). The client then reads and writes at the
//! data servers directly. This crate decodes all five layout types
//! ([`pnfs`](crate::pnfs)) and does the arithmetic that maps a file offset
//! to a data server, a filehandle and an offset there. Connecting to a data
//! server is the caller's business, as connections always are: give the
//! transport to another [`Nfs4Client`], open a session there with the
//! metadata server's own parameters marked for a data server
//! ([`session_params`](Nfs4Client::session_params), then
//! [`SessionParams::for_data_server`](super::SessionParams::for_data_server)),
//! and use [`read_at`](Nfs4Client::read_at), [`write_at`](Nfs4Client::write_at)
//! and [`commit`](Nfs4Client::commit) with the filehandle the layout gave and
//! the OPEN, delegation, or LOCK stateid (with `seqid = 0`, RFC 8881
//! sec. 13.9.1 — never the layout stateid, or for flexible files, the
//! `FfDataServer4::stateid`).

use onc_rpc_client::RpcTransport;

use super::{MinorVersion, Nfs4Client, Nfs4Error, check_status, take};
use crate::attr::{bitmap_bits, bitmap_of};
use crate::cb::{CbEvent, LayoutRecall4};
use crate::ops::{ArgOp, CompoundArgs};
use crate::pnfs::flexfiles::FfLayoutReturn4;
use crate::pnfs::{DeviceAddrBody, LayoutReturnBody};
use crate::res::ResOpData;
use crate::ssv::Ssv;
use crate::wire::{Nfs4Status, NfsTime4, OpenDelegation4, OpenDelegationType4, SecInfoEntry, Stateid4, Verifier4};
use crate::wire_v41::{CallbackSecParms4, DelegClaim4, DeviceAddr4, DeviceId4, GetDirDelegation4, Layout4, LayoutIoMode4, LayoutReturn4, LayoutReturnFile4, LayoutType4, LayoutUpdate4, OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS, OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION};

/// Largest device address [`Nfs4Client::getdeviceinfo`] will ask a server
/// for when the server says the first request was too small.
const MAX_DEVICE_ADDR_BYTES: u32 = 1024 * 1024;

/// Most device IDs [`Nfs4Client::device_list`] will collect.
const MAX_DEVICE_IDS: usize = 65_536;

/// What to ask LAYOUTGET for (`LAYOUTGET4args`, RFC 8881 sec. 18.43).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutGetRequest {
    /// Ask to be told by `CB_RECALLABLE_OBJ_AVAIL` when a layout becomes
    /// available, should this request be refused for lack of one.
    pub signal_layout_avail: bool,
    /// The kind of layout wanted.
    pub layout_type: LayoutType4,
    /// Whether the layout is for reading only or for reading and writing.
    pub iomode: LayoutIoMode4,
    /// First byte the layout should cover.
    pub offset: u64,
    /// Bytes it should cover; `u64::MAX` means to the end of the file.
    pub length: u64,
    /// Fewest bytes worth returning a layout for. Zero accepts any layout
    /// that covers `offset`.
    pub minlength: u64,
    /// The open, lock or delegation stateid the first time; the layout
    /// stateid from then on.
    pub stateid: Stateid4,
    /// Most bytes of layout the reply may hold.
    pub maxcount: u32,
}

impl LayoutGetRequest {
    /// A request for a layout covering the whole file.
    ///
    /// Right for file and flexible-files layouts. For a block or SCSI
    /// layout set `offset` and `length` to the range about to be read or
    /// written, as those layouts are granted an extent at a time; the Linux
    /// server answers `NFS4ERR_IO` to a block layout asked for to the end
    /// of the file.
    #[must_use]
    pub const fn whole_file(layout_type: LayoutType4, iomode: LayoutIoMode4, stateid: Stateid4) -> Self {
        Self { signal_layout_avail: false, layout_type, iomode, offset: 0, length: u64::MAX, minlength: 0, stateid, maxcount: 65_536 }
    }
}

/// What LAYOUTGET returned (`LAYOUTGET4resok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutGetReply {
    /// The layout must be returned when the file is closed for the last
    /// time.
    pub return_on_close: bool,
    /// The layout stateid, for later LAYOUTGET, LAYOUTCOMMIT and
    /// LAYOUTRETURN.
    pub stateid: Stateid4,
    /// The layout segments. Decode each with
    /// [`Layout4::decode_body`].
    pub layouts: Vec<Layout4>,
}

/// What LAYOUTCOMMIT tells the metadata server (`LAYOUTCOMMIT4args`,
/// RFC 8881 sec. 18.42).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutCommitRequest {
    /// First byte the client may have written.
    pub offset: u64,
    /// Bytes it may have written.
    pub length: u64,
    /// The commit is for data written before the metadata server restarted.
    pub reclaim: bool,
    /// The layout stateid.
    pub stateid: Stateid4,
    /// The offset of the last byte written, if the client extended the
    /// file: how the metadata server learns the new size.
    pub last_write_offset: Option<u64>,
    /// The modification time the client would like recorded.
    pub time_modify: Option<NfsTime4>,
    /// Layout-type-specific details.
    pub layoutupdate: LayoutUpdate4,
}

/// What a directory delegation should report (`GET_DIR_DELEGATION4args`,
/// RFC 8881 sec. 18.39).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirDelegationRequest {
    /// Ask to be told when a delegation becomes available, should this
    /// request be refused for lack of one.
    pub signal_deleg_avail: bool,
    /// Bitmap of the `NOTIFY4_*` changes wanted as notifications. Changes
    /// not asked for recall the delegation instead.
    pub notification_types: Vec<u32>,
    /// How long the server may hold back attribute-change notices for the
    /// directory's entries.
    pub child_attr_delay: NfsTime4,
    /// How long it may hold them back for the directory itself.
    pub dir_attr_delay: NfsTime4,
    /// Bitmap of entry attributes to be notified about.
    pub child_attributes: Vec<u32>,
    /// Bitmap of directory attributes to be notified about.
    pub dir_attributes: Vec<u32>,
}

impl<T: RpcTransport> Nfs4Client<T> {
    // -----------------------------------------------------------------------
    // Stateids
    // -----------------------------------------------------------------------

    /// `TEST_STATEID` -- ask which stateids the server still honours
    /// (RFC 8881 sec. 18.48).
    ///
    /// Returns one status per stateid, in order: what an operation using
    /// that stateid would get. This is how a client finds what was revoked
    /// after a `SEQ4_STATUS_*_STATE_REVOKED` flag.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn test_stateid(&self, stateids: Vec<Stateid4>) -> Result<Vec<Nfs4Status>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut res = self.run(vec![ArgOp::TestStateid { stateids }]).await?;
        match take(&mut res, 0) {
            ResOpData::TestStateid { status_codes } => Ok(status_codes.into_iter().map(Nfs4Status::from_u32).collect()),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `FREE_STATEID` -- tell the server to forget a stateid the client no
    /// longer uses, typically one it has learned was revoked (RFC 8881
    /// sec. 18.38).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn free_stateid(&self, stateid: Stateid4) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        self.run(vec![ArgOp::FreeStateid { stateid }]).await.map(drop)
    }

    // -----------------------------------------------------------------------
    // Security negotiation and the backchannel
    // -----------------------------------------------------------------------

    /// `SECINFO_NO_NAME` -- the security flavors acceptable for a
    /// filehandle itself (`SECINFO_STYLE4_CURRENT_FH`) or for its parent
    /// (`SECINFO_STYLE4_PARENT`) (RFC 8881 sec. 18.45).
    ///
    /// Pass `None` to ask about the root: PUTROOTFH is what a client is
    /// refused with `NFS4ERR_WRONGSEC`, and this is how it asks why.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn secinfo_no_name(&self, fh: Option<&[u8]>, style: u32) -> Result<Vec<SecInfoEntry>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let put = fh.map_or(ArgOp::Putrootfh, |fh| ArgOp::Putfh(fh.to_vec()));
        let mut res = self.run(vec![put, ArgOp::SecinfoNoName { style }]).await?;
        match take(&mut res, 1) {
            ResOpData::SecFlavors(entries) => Ok(entries),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `BACKCHANNEL_CTL` -- change the callback program number and the
    /// credentials the server uses on the session's backchannel (RFC 8881
    /// sec. 18.33).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc` or `Nfs4Error::Status`.
    pub async fn backchannel_ctl(&self, cb_program: u32, sec_parms: Vec<CallbackSecParms4>) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        self.run(vec![ArgOp::BackchannelCtl { cb_program, sec_parms }]).await.map(drop)
    }

    /// `SET_SSV` with a digest of the caller's making (RFC 8881
    /// sec. 18.47). Returns the server's digest, unchecked.
    ///
    /// The digest covers the SEQUENCE operation the request is sent behind,
    /// which the caller of this method does not get to see: a digest made
    /// beforehand cannot be right. This is for sending a wrong one on
    /// purpose. To change the SSV, use [`update_ssv`](Self::update_ssv).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn set_ssv(&self, ssv: &[u8], digest: &[u8]) -> Result<Vec<u8>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut res = self.run(vec![ArgOp::SetSsv { ssv: ssv.to_vec(), digest: digest.to_vec() }]).await?;
        match take(&mut res, 0) {
            ResOpData::SetSsv { digest } => Ok(digest),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `SET_SSV` with its digests computed and checked: change the SSV by
    /// combining `ssa_ssv` into it with exclusive-or (RFC 8881 sec. 18.47).
    ///
    /// The request proves knowledge of the current SSV with a digest over
    /// the SEQUENCE operation it is sent behind; the reply proves the server
    /// holds the new one with a digest over the SEQUENCE result. On success
    /// `ssv` is the new SSV.
    ///
    /// `ssa_ssv` must be as long as the SSV and should be random. The
    /// client ID must have been created with `SP4_SSV` protection, which
    /// servers grant only to a client using RPCSEC_GSS.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session;
    /// `Nfs4Error::Status(Inval)` when `ssa_ssv` is the wrong length (nothing
    /// is sent) or the client ID has no SSV; `NFS4ERR_BAD_SESSION_DIGEST`
    /// when the server's SSV is not this one;
    /// [`Nfs4Error::SsvDigestMismatch`] when the reply's digest is wrong, in
    /// which case `ssv` has still been updated, as the server's was;
    /// otherwise `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn update_ssv(&self, ssv: &mut Ssv, ssa_ssv: &[u8]) -> Result<(), Nfs4Error<T::Error>> {
        let Some(session) = self.session() else {
            return Err(Nfs4Error::WrongMinorVersion { needs: MinorVersion::V41, speaking: MinorVersion::V40 });
        };
        if ssa_ssv.len() != ssv.len() {
            return Err(Nfs4Error::Status(Nfs4Status::Inval));
        }
        // The digest covers the SEQUENCE the request is sent behind, which
        // is only known once a slot has been taken -- and again if the slot
        // has to be brought back in step and the request re-sent.
        let current = ssv.clone();
        let seal = move |sequence: &ArgOp, rest: &mut [ArgOp]| {
            if let Some(ArgOp::SetSsv { digest, .. }) = rest.first_mut() {
                *digest = current.request_digest(sequence).unwrap_or_default();
            }
        };
        let mut args = CompoundArgs { tag: String::new(), minorversion: self.minor_version().as_u32(), ops: vec![ArgOp::Illegal, ArgOp::SetSsv { ssv: ssa_ssv.to_vec(), digest: Vec::new() }] };
        // Run twice, the second SET_SSV would be refused or, worse, applied
        // again: the reply is to be kept.
        let (mut res, sequence_result) = self.on_slot(&session, &mut args, true, Some(&seal)).await?;
        check_status(res.status)?;
        let ResOpData::SetSsv { digest } = take(&mut res, 0) else {
            return Err(Nfs4Error::MissingResult);
        };
        // The server has changed its SSV; this one follows whatever the
        // digest turns out to be.
        let _same_length = ssv.update(ssa_ssv);
        if ssv.reply_digest_matches(&sequence_result, &digest) { Ok(()) } else { Err(Nfs4Error::SsvDigestMismatch) }
    }

    // -----------------------------------------------------------------------
    // Delegations without an open
    // -----------------------------------------------------------------------

    /// `WANT_DELEGATION` -- ask for a delegation on a file without opening
    /// it (RFC 8881 sec. 18.49).
    ///
    /// `want` holds `OPEN4_SHARE_ACCESS_WANT_*` bits. The reply is the
    /// delegation, or `OpenDelegation4::NoneExt` saying why there is none.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn want_delegation(&self, fh: &[u8], want: u32, claim: DelegClaim4) -> Result<OpenDelegation4, Nfs4Error<T::Error>> {
        let needs_v42 = want & (OPEN4_SHARE_ACCESS_WANT_DELEG_TIMESTAMPS | OPEN4_SHARE_ACCESS_WANT_OPEN_XOR_DELEGATION) != 0 || matches!(claim, DelegClaim4::Previous(OpenDelegationType4::ReadAttrsDeleg | OpenDelegationType4::WriteAttrsDeleg));
        self.require(if needs_v42 { MinorVersion::V42 } else { MinorVersion::V41 })?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::WantDelegation { want, claim }]).await?;
        match take(&mut res, 1) {
            ResOpData::WantDelegation(delegation) => Ok(delegation),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `GET_DIR_DELEGATION` -- ask for a delegation on a directory, with
    /// notifications of the changes `request` names (RFC 8881 sec. 18.39).
    ///
    /// While the delegation is held the client may cache the directory:
    /// the server reports each change by `CB_NOTIFY`, or recalls the
    /// delegation. Return it with [`delegreturn`](Self::delegreturn).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn get_dir_delegation(&self, fh: &[u8], request: DirDelegationRequest) -> Result<GetDirDelegation4, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let DirDelegationRequest { signal_deleg_avail, notification_types, child_attr_delay, dir_attr_delay, child_attributes, dir_attributes } = request;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::GetDirDelegation { signal_deleg_avail, notification_types, child_attr_delay, dir_attr_delay, child_attributes, dir_attributes }]).await?;
        match take(&mut res, 1) {
            ResOpData::GetDirDelegation(reply) => Ok(reply),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    // -----------------------------------------------------------------------
    // pNFS: layouts
    // -----------------------------------------------------------------------

    /// `LAYOUTGET` -- get a layout for part of a file (RFC 8881
    /// sec. 18.43).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session;
    /// `NFS4ERR_LAYOUTUNAVAILABLE` when the file has no layout of the type
    /// asked, and [`Nfs4Error::LayoutTryLater`] (carrying
    /// `will_signal_layout_avail`) when it has none for now;
    /// `NFS4ERR_BADLAYOUT` if the server returns a segment with a different
    /// layout type than requested; otherwise `Nfs4Error::Rpc`,
    /// `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn layoutget(&self, fh: &[u8], request: LayoutGetRequest) -> Result<LayoutGetReply, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let LayoutGetRequest { signal_layout_avail, layout_type, iomode, offset, length, minlength, stateid, maxcount } = request;
        let mut res = self.compound(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Layoutget { signal_layout_avail, layout_type, iomode, offset, length, minlength, stateid, maxcount }]).await?;
        match take(&mut res, 1) {
            ResOpData::Layoutget { return_on_close, stateid, layouts } if res.status == 0 => {
                // RFC 8881 sec. 18.43.3: every returned segment must match the
                // requested layout type.
                if layouts.iter().any(|seg| seg.layout_type != layout_type) {
                    return Err(Nfs4Error::Status(Nfs4Status::BadLayout));
                }
                Ok(LayoutGetReply { return_on_close, stateid, layouts })
            },
            ResOpData::LayoutTryLater { will_signal_layout_avail } if res.nfs_status() == Nfs4Status::LayoutTryLater => Err(Nfs4Error::LayoutTryLater { will_signal_layout_avail }),
            _ => {
                check_status(res.status)?;
                Err(Nfs4Error::MissingResult)
            },
        }
    }

    /// `LAYOUTCOMMIT` -- tell the metadata server what was written through
    /// a layout, so it can update the file's size and times (RFC 8881
    /// sec. 18.42).
    ///
    /// Returns the file's new size when the commit changed it.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn layoutcommit(&self, fh: &[u8], request: LayoutCommitRequest) -> Result<Option<u64>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let LayoutCommitRequest { offset, length, reclaim, stateid, last_write_offset, time_modify, layoutupdate } = request;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Layoutcommit { offset, length, reclaim, stateid, last_write_offset, time_modify, layoutupdate }]).await?;
        match take(&mut res, 1) {
            ResOpData::Layoutcommit { new_size } => Ok(new_size),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// `LAYOUTRETURN` -- give layouts back (RFC 8881 sec. 18.44).
    ///
    /// `fh` is the file for `LayoutReturn4::File`, any file on the file
    /// system for `Fsid`, and not needed for `All`. Returns the layout
    /// stateid if the client still holds part of the file's layout.
    ///
    /// A client with I/O errors to report and no layout stateid left --
    /// because the metadata server restarted -- reports them in a
    /// `File` return with the anonymous stateid (RFC 9737 sec. 2), or via
    /// [`layoutreturn_report_errors`](Self::layoutreturn_report_errors).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn layoutreturn(&self, fh: Option<&[u8]>, layout_type: LayoutType4, iomode: LayoutIoMode4, layoutreturn: LayoutReturn4, reclaim: bool) -> Result<Option<Stateid4>, Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut ops = Vec::with_capacity(2);
        ops.extend(fh.map(|fh| ArgOp::Putfh(fh.to_vec())));
        let at = ops.len();
        ops.push(ArgOp::Layoutreturn { reclaim, layout_type, iomode, layoutreturn });
        let mut res = self.run(ops).await?;
        match take(&mut res, at) {
            ResOpData::Layoutreturn { stateid } => Ok(stateid),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Report flexible-file data-server I/O errors after a metadata server
    /// restart during its grace period, using `LAYOUTRETURN` with
    /// `reclaim = true` and the anonymous stateid (RFC 9737 sec. 2).
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` below NFSv4.2; otherwise as
    /// [`layoutreturn`](Self::layoutreturn) or `Nfs4Error::Xdr`.
    pub async fn layoutreturn_report_errors(&self, fh: &[u8], report: &FfLayoutReturn4) -> Result<(), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V42)?;
        let body = report.encode_body().map_err(Nfs4Error::Xdr)?;
        let what = LayoutReturn4::File(LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid: Stateid4::ANONYMOUS, body });
        let _remaining = self.layoutreturn(Some(fh), LayoutType4::FlexFiles, LayoutIoMode4::Any, what, true).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // pNFS: devices
    // -----------------------------------------------------------------------

    /// `GETDEVICEINFO` -- the address of a device a layout names (RFC 8881
    /// sec. 18.40).
    ///
    /// `maxcount` bounds the reply. When `maxcount > 0` and the server says
    /// the address needs more room (`NFS4ERR_TOOSMALL`), the request is sent
    /// once more with the size the server asked for, up to 1 MiB. When
    /// `maxcount == 0`, the call registers or cancels device notifications
    /// without fetching the address (see also
    /// [`register_device_notifications`](Self::register_device_notifications)).
    /// `notify_types` is a bitmap (build it with
    /// [`bitmap_of`]) of the `NOTIFY_DEVICEID4_*`
    /// changes the client wants to hear of; the bitmap returned says which
    /// the server will send.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; `NFS4ERR_BADLAYOUT`
    /// if a fetched device address has a different layout type than asked;
    /// otherwise `Nfs4Error::Rpc`, `Nfs4Error::Status` or
    /// `Nfs4Error::MissingResult`.
    pub async fn getdeviceinfo(&self, deviceid: DeviceId4, layout_type: LayoutType4, maxcount: u32, notify_types: &[u32]) -> Result<(DeviceAddr4, Vec<u32>), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut maxcount = maxcount;
        let mut asked_again = false;
        loop {
            let mut res = self.compound(vec![ArgOp::Getdeviceinfo { deviceid, layout_type, maxcount, notify_types: notify_types.to_vec() }]).await?;
            match take(&mut res, 0) {
                ResOpData::GetDeviceInfo { device_addr, notification } if res.status == 0 => {
                    if maxcount > 0 && device_addr.layout_type != layout_type {
                        return Err(Nfs4Error::Status(Nfs4Status::BadLayout));
                    }
                    return Ok((device_addr, notification));
                },
                ResOpData::DeviceInfoTooSmall { mincount } if maxcount > 0 && !asked_again && mincount > maxcount && mincount <= MAX_DEVICE_ADDR_BYTES => {
                    maxcount = mincount;
                    asked_again = true;
                },
                _ => {
                    check_status(res.status)?;
                    return Err(Nfs4Error::MissingResult);
                },
            }
        }
    }

    /// Register or cancel device-ID notifications for `deviceid` without
    /// fetching the device address (`GETDEVICEINFO` with `gdia_maxcount = 0`,
    /// RFC 8881 sec. 18.40.3).
    ///
    /// `notify_bits` are `NOTIFY_DEVICEID4_*` bit numbers (pass `&[]` to
    /// cancel all notifications). Returns the bit numbers the server accepted.
    ///
    /// # Errors
    ///
    /// As [`getdeviceinfo`](Self::getdeviceinfo).
    pub async fn register_device_notifications(&self, deviceid: DeviceId4, layout_type: LayoutType4, notify_bits: &[u32]) -> Result<Vec<u32>, Nfs4Error<T::Error>> {
        let (_addr, granted) = self.getdeviceinfo(deviceid, layout_type, 0, &bitmap_of(notify_bits)).await?;
        Ok(bitmap_bits(&granted).collect())
    }

    /// The device `deviceid` names, decoded for its layout type.
    ///
    /// [`getdeviceinfo`](Self::getdeviceinfo) with no notifications asked,
    /// then [`DeviceAddr4::decode_body`].
    ///
    /// # Errors
    ///
    /// As [`getdeviceinfo`](Self::getdeviceinfo), plus `Nfs4Error::Xdr`
    /// when the address does not decode.
    pub async fn device(&self, deviceid: DeviceId4, layout_type: LayoutType4) -> Result<DeviceAddrBody, Nfs4Error<T::Error>> {
        let (addr, _notification) = self.getdeviceinfo(deviceid, layout_type, 65_536, &[]).await?;
        addr.decode_body().map_err(Nfs4Error::Xdr)
    }

    /// `GETDEVICELIST` -- one page of the device IDs in use on the file
    /// system holding `fh` (RFC 8881 sec. 18.41, optional in v4.1; removed in
    /// NFSv4.2 per RFC 7862 sec. 14.2).
    ///
    /// Returns `(device_ids, cookie, cookieverf, eof)`; pass the cookie and
    /// verifier back for the next page. Servers that do not implement it
    /// (including all NFSv4.2 servers) answer `NFS4ERR_NOTSUPP`.
    ///
    /// # Errors
    ///
    /// `Nfs4Error::WrongMinorVersion` without a session; otherwise
    /// `Nfs4Error::Rpc`, `Nfs4Error::Status` or `Nfs4Error::MissingResult`.
    pub async fn getdevicelist(&self, fh: &[u8], layout_type: LayoutType4, maxdevices: u32, cookie: u64, cookieverf: Verifier4) -> Result<(Vec<DeviceId4>, u64, Verifier4, bool), Nfs4Error<T::Error>> {
        self.require(MinorVersion::V41)?;
        let mut res = self.run(vec![ArgOp::Putfh(fh.to_vec()), ArgOp::Getdevicelist { layout_type, maxdevices, cookie, cookieverf }]).await?;
        match take(&mut res, 1) {
            ResOpData::GetDeviceList { cookie, cookieverf, deviceid_list, eof } => Ok((deviceid_list, cookie, cookieverf, eof)),
            _ => Err(Nfs4Error::MissingResult),
        }
    }

    /// Every device ID in use on the file system holding `fh`:
    /// [`getdevicelist`](Self::getdevicelist) to the end.
    ///
    /// The server is untrusted, so the end-of-list flag is not the only
    /// exit: the listing also stops on an empty page, on a cookie that does
    /// not advance, and after 65,536 IDs.
    ///
    /// # Errors
    ///
    /// As [`getdevicelist`](Self::getdevicelist).
    pub async fn device_list(&self, fh: &[u8], layout_type: LayoutType4) -> Result<Vec<DeviceId4>, Nfs4Error<T::Error>> {
        let mut all = Vec::new();
        let mut cookie = 0;
        let mut cookieverf = [0; 8];
        loop {
            let (page, next, verf, eof) = self.getdevicelist(fh, layout_type, 128, cookie, cookieverf).await?;
            let empty = page.is_empty();
            all.extend(page);
            if eof || empty || next == cookie || all.len() >= MAX_DEVICE_IDS {
                all.truncate(MAX_DEVICE_IDS);
                return Ok(all);
            }
            cookie = next;
            cookieverf = verf;
        }
    }

    // -----------------------------------------------------------------------
    // Callbacks
    // -----------------------------------------------------------------------

    /// Do what a callback obliges the client to do.
    ///
    /// A server recalling something waits for the client to give it back,
    /// and revokes it if the client does not. This sends the answer each
    /// recall calls for:
    ///
    /// - a recalled delegation is returned (DELEGRETURN);
    /// - a recalled layout is returned (LAYOUTRETURN), whether for one
    ///   file's range or for every layout the client holds;
    /// - a recalled slot is retired from the session's slot table and
    ///   acknowledged with a lone `SEQUENCE` (RFC 8881 sec. 20.8.3).
    ///
    /// Returns whether the event was one of those. The rest need nothing
    /// sent -- or need something only the caller can decide, as with a
    /// recall of every layout on one file system, which is returned through
    /// a filehandle on it ([`layoutreturn`](Self::layoutreturn) with
    /// `LayoutReturn4::Fsid`).
    ///
    /// A client that cached writes under a delegation or layout writes them
    /// back before calling this: once returned, the stateid is gone.
    ///
    /// # Errors
    ///
    /// Returns `Nfs4Error::Rpc` or `Nfs4Error::Status` from the operation
    /// sent.
    pub async fn answer_callback(&self, event: &CbEvent) -> Result<bool, Nfs4Error<T::Error>> {
        match event {
            CbEvent::Recall { stateid, fh, .. } => {
                self.delegreturn(fh, *stateid).await?;
                Ok(true)
            },
            CbEvent::LayoutRecall { layout_type, iomode, recall, .. } => match recall {
                LayoutRecall4::File { fh, offset, length, stateid } => {
                    let body = LayoutReturnBody::empty_for(*layout_type);
                    let what = LayoutReturn4::File(LayoutReturnFile4 { offset: *offset, length: *length, stateid: *stateid, body });
                    let _remaining = self.layoutreturn(Some(fh), *layout_type, *iomode, what, false).await?;
                    Ok(true)
                },
                LayoutRecall4::All => {
                    let _remaining = self.layoutreturn(None, *layout_type, *iomode, LayoutReturn4::All, false).await?;
                    Ok(true)
                },
                LayoutRecall4::Fsid(_) => Ok(false),
            },
            CbEvent::RecallSlot { target_highest_slotid } => {
                let Some(session) = self.session() else {
                    return Ok(false);
                };
                session.set_target_highest_slotid(*target_highest_slotid);
                // RFC 8881 sec. 20.8.3: acknowledge the reduced highest slot
                // with a lone SEQUENCE.
                let _res = self.run(Vec::new()).await?;
                Ok(true)
            },
            _ => Ok(false),
        }
    }
}
