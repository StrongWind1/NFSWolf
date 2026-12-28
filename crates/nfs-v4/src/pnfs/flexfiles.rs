//! The flexible file layout (`LAYOUT4_FLEX_FILES`, [RFC 8435]).
//!
//! A flexible file layout points at ordinary NFS servers -- NFSv3 or any
//! NFSv4 minor version -- holding the file's data, optionally mirrored. The
//! layout ([`FfLayout4`]) lists the mirrors; each mirror lists the storage
//! devices a stripe visits; each device's address ([`FfDeviceAddr4`]) gives
//! where it is and which NFS versions it speaks.
//!
//! The client reports what happened on the storage devices when it returns
//! the layout ([`FfLayoutReturn4`]), in LAYOUTSTATS ([`FfLayoutUpdate4`])
//! and, per [RFC 9766], in `LAYOUT_WCC` ([`FfLayoutWcc4`]).
//!
//! [RFC 8435]: https://www.rfc-editor.org/rfc/rfc8435
//! [RFC 9766]: https://www.rfc-editor.org/rfc/rfc9766

use std::io::{Read, Write};

use crate::pnfs::{MultipathList4, body_codec, from_body_prefix, to_body};
use crate::wire::{Fattr4, Netaddr4, NfsTime4, Stateid4};
use crate::wire_v41::DeviceId4;
pub use crate::wire_v41::{RCA4_TYPE_MASK_FF_LAYOUT_MAX, RCA4_TYPE_MASK_FF_LAYOUT_MIN};
use crate::wire_v42::{DeviceError4, IoInfo4};
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode, bytes_left_over, decode_prefix};

/// The client need not send LAYOUTCOMMIT (`FF_FLAGS_NO_LAYOUTCOMMIT`, RFC 8435 sec. 5.1).
pub const FF_FLAGS_NO_LAYOUTCOMMIT: u32 = 0x0000_0001;
/// Hint that the client should not fall back to I/O through the metadata server
/// (`FF_FLAGS_NO_IO_THRU_MDS`, RFC 8435 sec. 5.1).
pub const FF_FLAGS_NO_IO_THRU_MDS: u32 = 0x0000_0002;
/// A read-write layout does not permit reads (`FF_FLAGS_NO_READ_IO`, RFC 8435 sec. 5.1).
pub const FF_FLAGS_NO_READ_IO: u32 = 0x0000_0004;
/// The client may write to one mirror and let the server copy
/// (`FF_FLAGS_WRITE_ONE_MIRROR`, RFC 8435 sec. 5.1).
pub const FF_FLAGS_WRITE_ONE_MIRROR: u32 = 0x0000_0008;

/// One way to talk to a storage device (`ff_device_versions4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FfDeviceVersions4 {
    /// NFS version: 3 or 4.
    pub version: u32,
    /// NFSv4 minor version; 0 for NFSv3.
    pub minorversion: u32,
    /// Largest READ the device accepts.
    pub rsize: u32,
    /// Largest WRITE the device accepts.
    pub wsize: u32,
    /// The metadata server and the device share state, so the layout's
    /// stateid is valid on the device. When false, an NFSv4 device is
    /// written with the anonymous stateid and an NFSv3 one with the uid and
    /// gid the layout names.
    pub tightly_coupled: bool,
}

/// A storage device (`ff_device_addr4`), the `da_addr_body` of a
/// flexible-file device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfDeviceAddr4 {
    /// The device's addresses; any one reaches it.
    pub netaddrs: MultipathList4,
    /// The NFS versions it speaks. A data server's `fh_vers` has one
    /// filehandle per entry here, in the same order.
    pub versions: Vec<FfDeviceVersions4>,
}

/// One storage device's part in a mirror (`ff_data_server4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfDataServer4 {
    /// The device.
    pub deviceid: DeviceId4,
    /// How fast the server expects this device to be, relative to the
    /// others; higher is faster.
    pub efficiency: u32,
    /// The stateid to use on a tightly coupled device; anonymous otherwise.
    pub stateid: Stateid4,
    /// The data file's filehandle for each version the device speaks.
    pub fh_vers: Vec<Vec<u8>>,
    /// The user to do I/O as on a loosely coupled device: a numeric string
    /// for the AUTH_SYS uid.
    pub user: String,
    /// The group to do I/O as on a loosely coupled device.
    pub group: String,
}

/// One copy of the file (`ff_mirror4`): the storage devices its stripes
/// visit, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfMirror4 {
    /// The devices; more than one means the mirror is striped.
    pub data_servers: Vec<FfDataServer4>,
}

/// A flexible-file layout segment (`ff_layout4`), the `loc_body` of a
/// layout of type `LAYOUT4_FLEX_FILES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfLayout4 {
    /// Stripe unit size in bytes; meaningful when a mirror has more than
    /// one data server.
    pub stripe_unit: u64,
    /// The mirrors. Each holds the whole byte range of the segment.
    pub mirrors: Vec<FfMirror4>,
    /// `FF_FLAGS_*` bits.
    pub flags: u32,
    /// How often, in seconds, the server would like LAYOUTSTATS; 0 for no
    /// preference.
    pub stats_collect_hint: u32,
}

/// An I/O error seen on storage devices (`ff_ioerr4`, RFC 8435 sec. 9.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfIoErr4 {
    /// First byte of the failed I/O.
    pub offset: u64,
    /// Its length.
    pub length: u64,
    /// The stateid it used.
    pub stateid: Stateid4,
    /// What each device returned.
    pub errors: Vec<DeviceError4>,
}

/// How long I/O took (`ff_io_latency4`, RFC 8435 sec. 9.2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FfIoLatency4 {
    /// Requests the application made.
    pub ops_requested: u64,
    /// Bytes the application asked for.
    pub bytes_requested: u64,
    /// Requests the device completed.
    pub ops_completed: u64,
    /// Bytes the device completed.
    pub bytes_completed: u64,
    /// Bytes asked for that were never delivered.
    pub bytes_not_delivered: u64,
    /// Time with at least one request outstanding.
    pub total_busy_time: NfsTime4,
    /// Sum of every request's completion time.
    pub aggregate_completion_time: NfsTime4,
}

/// Statistics for one data file (`ff_layoutupdate4`, RFC 8435 sec. 9.2.2),
/// the `lou_body` of a LAYOUTSTATS for a flexible-file layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfLayoutUpdate4 {
    /// The device address the I/O went to.
    pub addr: Netaddr4,
    /// The data file's filehandle.
    pub fhandle: Vec<u8>,
    /// Read latency.
    pub read: FfIoLatency4,
    /// Write latency.
    pub write: FfIoLatency4,
    /// The period the statistics cover.
    pub duration: NfsTime4,
    /// True when the reported I/O was serviced locally (for example, from the
    /// client's own cache rather than over the network, RFC 8435 sec. 9.2.2).
    pub local: bool,
}

/// Statistics reported with a layout return (`ff_iostats4`, RFC 8435
/// sec. 9.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfIoStats4 {
    /// First byte covered.
    pub offset: u64,
    /// Bytes covered.
    pub length: u64,
    /// The layout stateid.
    pub stateid: Stateid4,
    /// Reads done.
    pub read: IoInfo4,
    /// Writes done.
    pub write: IoInfo4,
    /// The device.
    pub deviceid: DeviceId4,
    /// Latency detail.
    pub layoutupdate: FfLayoutUpdate4,
}

/// What a client reports when returning a flexible-file layout
/// (`ff_layoutreturn4`, RFC 8435 sec. 9.3), the `lrf_body` of the
/// LAYOUTRETURN.
///
/// After a metadata server restart a client reports errors it could not
/// report before by sending this with the anonymous stateid during the
/// grace period (RFC 9737 sec. 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FfLayoutReturn4 {
    /// I/O errors seen.
    pub ioerr_report: Vec<FfIoErr4>,
    /// I/O statistics.
    pub iostats_report: Vec<FfIoStats4>,
}

/// A preference for how many mirrors a new file gets (`ff_layouthint4`,
/// RFC 8435 sec. 12.1), the `loh_body` of a flexible-file hint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FfLayoutHint4 {
    /// The wanted number of mirrors, if the client has a preference
    /// (`ff_mirrors_hint`).
    pub mirrors: Option<u32>,
}

/// Attributes the client saw on one data file (`ff_data_server_wcc4`,
/// RFC 9766 sec. 3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfDataServerWcc4 {
    /// The device, as in the layout.
    pub deviceid: DeviceId4,
    /// The stateid, as in the layout.
    pub stateid: Stateid4,
    /// The filehandles, as in the layout. Device, stateid and filehandles
    /// together say which data file the attributes belong to.
    pub fh_vers: Vec<Vec<u8>>,
    /// The attributes, mapped to NFSv4 form.
    pub attributes: Fattr4,
}

/// Attributes for one mirror's data files (`ff_mirror_wcc4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfMirrorWcc4 {
    /// One entry per data file reported.
    pub data_servers: Vec<FfDataServerWcc4>,
}

/// The `lowa_body` of a `LAYOUT_WCC` for a flexible-file layout
/// (`ff_layout_wcc4`, RFC 9766 sec. 3.7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FfLayoutWcc4 {
    /// The mirrors with attributes to report.
    pub mirrors: Vec<FfMirrorWcc4>,
}

impl XdrEncode for FfDeviceVersions4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.version);
        e.u32(self.minorversion);
        e.u32(self.rsize);
        e.u32(self.wsize);
        e.bool(self.tightly_coupled);
    }
}

impl XdrDecode for FfDeviceVersions4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { version: d.u32()?, minorversion: d.u32()?, rsize: d.u32()?, wsize: d.u32()?, tightly_coupled: d.bool()? })
    }
}

impl XdrEncode for FfDeviceAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.netaddrs);
        e.enc_list(&self.versions);
    }
}

impl XdrDecode for FfDeviceAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { netaddrs: d.dec_list()?, versions: d.dec_list()? })
    }
}

impl XdrEncode for FfDataServer4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.deviceid);
        e.u32(self.efficiency);
        e.stateid(&self.stateid);
        e.list(&self.fh_vers, |e, fh| e.opaque(fh));
        e.string(&self.user);
        e.string(&self.group);
    }
}

impl XdrDecode for FfDataServer4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { deviceid: d.fixed()?, efficiency: d.u32()?, stateid: d.stateid()?, fh_vers: d.list(Dec::opaque)?, user: d.string()?, group: d.string()? })
    }
}

impl XdrEncode for FfMirror4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.data_servers);
    }
}

impl XdrDecode for FfMirror4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { data_servers: d.dec_list()? })
    }
}

impl XdrEncode for FfLayout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.stripe_unit);
        e.enc_list(&self.mirrors);
        e.u32(self.flags);
        e.u32(self.stats_collect_hint);
    }
}

impl XdrDecode for FfLayout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { stripe_unit: d.u64()?, mirrors: d.dec_list()?, flags: d.u32()?, stats_collect_hint: d.u32()? })
    }
}

impl XdrEncode for FfIoErr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.offset);
        e.u64(self.length);
        e.stateid(&self.stateid);
        e.enc_list(&self.errors);
    }
}

impl XdrDecode for FfIoErr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { offset: d.u64()?, length: d.u64()?, stateid: d.stateid()?, errors: d.dec_list()? })
    }
}

impl XdrEncode for FfIoLatency4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.ops_requested);
        e.u64(self.bytes_requested);
        e.u64(self.ops_completed);
        e.u64(self.bytes_completed);
        e.u64(self.bytes_not_delivered);
        e.enc(&self.total_busy_time);
        e.enc(&self.aggregate_completion_time);
    }
}

impl XdrDecode for FfIoLatency4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { ops_requested: d.u64()?, bytes_requested: d.u64()?, ops_completed: d.u64()?, bytes_completed: d.u64()?, bytes_not_delivered: d.u64()?, total_busy_time: d.dec()?, aggregate_completion_time: d.dec()? })
    }
}

impl XdrEncode for FfLayoutUpdate4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc(&self.addr);
        e.opaque(&self.fhandle);
        e.enc(&self.read);
        e.enc(&self.write);
        e.enc(&self.duration);
        e.bool(self.local);
    }
}

impl XdrDecode for FfLayoutUpdate4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { addr: d.dec()?, fhandle: d.opaque()?, read: d.dec()?, write: d.dec()?, duration: d.dec()?, local: d.bool()? })
    }
}

impl XdrEncode for FfIoStats4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u64(self.offset);
        e.u64(self.length);
        e.stateid(&self.stateid);
        e.enc(&self.read);
        e.enc(&self.write);
        e.fixed(&self.deviceid);
        e.enc(&self.layoutupdate);
    }
}

impl XdrDecode for FfIoStats4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { offset: d.u64()?, length: d.u64()?, stateid: d.stateid()?, read: d.dec()?, write: d.dec()?, deviceid: d.fixed()?, layoutupdate: d.dec()? })
    }
}

impl XdrEncode for FfLayoutReturn4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.ioerr_report);
        e.enc_list(&self.iostats_report);
    }
}

impl XdrDecode for FfLayoutReturn4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { ioerr_report: d.dec_list()?, iostats_report: d.dec_list()? })
    }
}

impl XdrEncode for FfLayoutHint4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        // ff_mirrors_hint is a union on a bool: the wire form of optional
        // data.
        e.option(self.mirrors.as_ref(), |e, n| e.u32(*n));
    }
}

impl XdrDecode for FfLayoutHint4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { mirrors: d.option(Dec::u32)? })
    }
}

impl XdrEncode for FfDataServerWcc4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.deviceid);
        e.stateid(&self.stateid);
        e.list(&self.fh_vers, |e, fh| e.opaque(fh));
        e.put(&self.attributes);
    }
}

impl XdrDecode for FfDataServerWcc4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { deviceid: d.fixed()?, stateid: d.stateid()?, fh_vers: d.list(Dec::opaque)?, attributes: d.get()? })
    }
}

impl XdrEncode for FfMirrorWcc4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.data_servers);
    }
}

impl XdrDecode for FfMirrorWcc4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { data_servers: d.dec_list()? })
    }
}

impl XdrEncode for FfLayoutWcc4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.enc_list(&self.mirrors);
    }
}

impl XdrDecode for FfLayoutWcc4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { mirrors: d.dec_list()? })
    }
}

body_codec!(FfLayoutUpdate4, FfLayoutReturn4, FfLayoutHint4, FfLayoutWcc4);

// The Linux server reckons the length of the two bodies it sends loosely:
// for each string in them it counts eight bytes plus the string's own
// length, whatever the padding, where XDR takes four plus the length
// rounded up (`nfsd4_ff_encode_layoutget` and `nfsd4_ff_encode_getdeviceinfo`
// in fs/nfsd/flexfilelayoutxdr.c). The length it declares is therefore a
// few bytes more than what it wrote, or in a layout, where it also leaves
// four bytes out of the count, up to two bytes less. The Linux client
// reads past both; the two decoders below do too, and are strict about
// everything else.

/// Slack per data server in an `ff_layout4` body from Linux knfsd: two strings
/// overcounted by at most 4 bytes each, less the 4-byte hint left out.
const FF_LAYOUT_SLACK_PER_DS: usize = 4;
/// Slack per netaddr in an `ff_device_addr4` body from Linux knfsd: two
/// strings (`na_r_netid`, `na_r_addr`) overcounted by at most 4 bytes each.
const FF_DEVICE_ADDR_SLACK_PER_NETADDR: usize = 8;

impl FfLayout4 {
    /// Decode from the opaque body the protocol carries it in.
    ///
    /// Accepts what the Linux server sends where it departs from
    /// `ff_layout4`: a body that stops up to four bytes short, inside its
    /// last field, or runs up to `4 * data_server_count` bytes past it. A
    /// `ffl_stats_collect_hint` that is not all there reads as 0, no
    /// preference.
    ///
    /// # Errors
    ///
    /// Returns an error when the body is not otherwise a well-formed value
    /// of this type.
    pub fn decode_body(body: &[u8]) -> onc_xdr::Result<Self> {
        let ((stripe_unit, mirrors, flags), rest) = decode_prefix(body, |d| Ok((d.u64()?, d.dec_list::<FfMirror4>()?, d.u32()?)))?;
        let (stats_collect_hint, after) = match rest.split_first_chunk::<4>() {
            Some((hint, after)) => (u32::from_be_bytes(*hint), after),
            // Cut short: there is no hint, and nothing after it.
            None => (0, [].as_slice()),
        };
        let ds_count: usize = mirrors.iter().map(|m| m.data_servers.len()).sum();
        let max_slack = ds_count.max(1).saturating_mul(FF_LAYOUT_SLACK_PER_DS);
        if after.len() > max_slack {
            return Err(bytes_left_over());
        }
        Ok(Self { stripe_unit, mirrors, flags, stats_collect_hint })
    }

    /// Encode as the opaque body the protocol carries it in.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length does not fit XDR's
    /// 32-bit count.
    pub fn encode_body(&self) -> onc_xdr::Result<Vec<u8>> {
        to_body(self)
    }
}

impl FfDeviceAddr4 {
    /// Decode from the opaque body the protocol carries it in.
    ///
    /// Accepts up to `8 * netaddrs.len().max(1)` trailing bytes, which the
    /// Linux server leaves there.
    ///
    /// # Errors
    ///
    /// Returns an error when the body is not otherwise a well-formed value
    /// of this type.
    pub fn decode_body(body: &[u8]) -> onc_xdr::Result<Self> {
        let (addr, after) = from_body_prefix::<Self>(body)?;
        let max_slack = addr.netaddrs.len().max(1).saturating_mul(FF_DEVICE_ADDR_SLACK_PER_NETADDR);
        if after.len() > max_slack {
            return Err(bytes_left_over());
        }
        Ok(addr)
    }

    /// Encode as the opaque body the protocol carries it in.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length does not fit XDR's
    /// 32-bit count.
    pub fn encode_body(&self) -> onc_xdr::Result<Vec<u8>> {
        to_body(self)
    }
}

impl FfDeviceVersions4 {
    /// True when the version/minorversion pair and transfer sizes are valid
    /// per RFC 8435 sec. 4.1 (NFSv3 with minorversion 0, or NFSv4.0/4.1/4.2,
    /// with positive `rsize` and `wsize`).
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        let ver_ok = matches!((self.version, self.minorversion), (3, 0) | (4, 0..=2));
        ver_ok && self.rsize > 0 && self.wsize > 0
    }
}

/// Where one stripe unit lives within a mirror (RFC 8435 sec. 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FfStripeLocation<'a> {
    /// The data server, as an index into the mirror's `data_servers`.
    pub index: usize,
    /// The data server.
    pub data_server: &'a FfDataServer4,
    /// The offset to use on it: the file's own offset, since flexible files
    /// map sparsely.
    pub ds_offset: u64,
    /// Bytes from that offset to the end of the stripe unit, or `u64::MAX`
    /// when the mirror is not striped.
    pub remaining_in_stripe_unit: u64,
}

impl FfMirror4 {
    /// The data server holding the byte at `file_offset`, for a layout
    /// with the given stripe unit.
    ///
    /// RFC 8435 sec. 6: with W data servers and a stripe unit of U bytes,
    /// byte L is on server `(L / U) % W`, at offset L. A mirror with one
    /// data server is not striped, whatever U is.
    ///
    /// Returns `None` for a mirror with no data servers, or a striped one
    /// whose stripe unit is zero.
    #[must_use]
    pub fn locate(&self, stripe_unit: u64, file_offset: u64) -> Option<FfStripeLocation<'_>> {
        let width = self.data_servers.len();
        if width <= 1 {
            let data_server = self.data_servers.first()?;
            return Some(FfStripeLocation { index: 0, data_server, ds_offset: file_offset, remaining_in_stripe_unit: u64::MAX });
        }
        if stripe_unit == 0 {
            return None;
        }
        let index = usize::try_from((file_offset / stripe_unit) % width as u64).ok()?;
        let data_server = self.data_servers.get(index)?;
        Some(FfStripeLocation { index, data_server, ds_offset: file_offset, remaining_in_stripe_unit: stripe_unit - file_offset % stripe_unit })
    }
}

impl FfLayout4 {
    /// Whether `FF_FLAGS_NO_LAYOUTCOMMIT` is set.
    #[must_use]
    pub const fn no_layoutcommit(&self) -> bool {
        self.flags & FF_FLAGS_NO_LAYOUTCOMMIT != 0
    }

    /// Whether `FF_FLAGS_NO_IO_THRU_MDS` is set.
    #[must_use]
    pub const fn no_io_thru_mds(&self) -> bool {
        self.flags & FF_FLAGS_NO_IO_THRU_MDS != 0
    }

    /// Whether `FF_FLAGS_NO_READ_IO` is set.
    #[must_use]
    pub const fn no_read_io(&self) -> bool {
        self.flags & FF_FLAGS_NO_READ_IO != 0
    }

    /// Whether `FF_FLAGS_WRITE_ONE_MIRROR` is set.
    #[must_use]
    pub const fn write_one_mirror(&self) -> bool {
        self.flags & FF_FLAGS_WRITE_ONE_MIRROR != 0
    }

    /// Whether this layout has at least one mirror, every mirror has at least
    /// one data server, and any striped mirror has a non-zero `stripe_unit`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.mirrors.is_empty() && self.mirrors.iter().all(|m| !m.data_servers.is_empty() && (m.data_servers.len() == 1 || self.stripe_unit > 0))
    }

    /// Locate `file_offset` across every mirror (e.g. for client-side
    /// mirrored writes when `FF_FLAGS_WRITE_ONE_MIRROR` is not set, RFC 8435
    /// sec. 8.2).
    #[must_use]
    pub fn locate_all_mirrors(&self, file_offset: u64) -> Vec<(usize, FfStripeLocation<'_>)> {
        self.mirrors.iter().enumerate().filter_map(|(i, m)| m.locate(self.stripe_unit, file_offset).map(|loc| (i, loc))).collect()
    }

    /// The mirror a reader should prefer: the non-empty mirror whose minimum
    /// data-server efficiency is highest (breaking ties in favor of the first
    /// mirror, RFC 8435 sec. 8.1). The client is free to choose otherwise; it
    /// knows its own network.
    #[must_use]
    pub fn most_efficient_mirror(&self) -> Option<(usize, &FfMirror4)> {
        let mut best: Option<(usize, &FfMirror4, u32)> = None;
        for (idx, mirror) in self.mirrors.iter().enumerate() {
            let Some(eff) = mirror.data_servers.iter().map(|ds| ds.efficiency).min() else {
                continue;
            };
            if best.is_none_or(|(_, _, best_eff)| eff > best_eff) {
                best = Some((idx, mirror, eff));
            }
        }
        best.map(|(idx, mirror, _)| (idx, mirror))
    }
}

impl FfDataServer4 {
    /// The filehandle to use with entry `version_index` of the device's
    /// `versions` list (RFC 8435 sec. 5.1): the two lists run in parallel.
    #[must_use]
    pub fn fh_for_version(&self, version_index: usize) -> Option<&[u8]> {
        self.fh_vers.get(version_index).map(Vec::as_slice)
    }

    /// Parse `user` as a numeric `AUTH_SYS` UID (RFC 8435 sec. 5.1).
    #[must_use]
    pub fn parse_uid(&self) -> Option<u32> {
        self.user.parse().ok()
    }

    /// Parse `group` as a numeric `AUTH_SYS` GID (RFC 8435 sec. 5.1).
    #[must_use]
    pub fn parse_gid(&self) -> Option<u32> {
        self.group.parse().ok()
    }
}

impl FfDataServerWcc4 {
    /// Build an `FfDataServerWcc4` encoding the 8 required NFSv3-to-NFSv4.2
    /// WCC attributes from RFC 9766 sec. 3.4.2 Table 1 (`size`, `space_used`,
    /// `mode`, `owner`, `owner_group`, `time_access`, `time_modify`,
    /// `time_metadata`).
    ///
    /// # Errors
    ///
    /// Returns an XDR encoding error if attribute encoding fails.
    pub fn from_wcc_attrs(deviceid: DeviceId4, stateid: Stateid4, fh_vers: Vec<Vec<u8>>, size: u64, space_used: u64, mode: u32, uid: u32, gid: u32, atime: NfsTime4, mtime: NfsTime4, ctime: NfsTime4) -> onc_xdr::Result<Self> {
        use crate::attr::Attr4;
        let attributes = Fattr4::from_attrs([Attr4::Size(size), Attr4::Mode(mode), Attr4::Owner(uid.to_string()), Attr4::OwnerGroup(gid.to_string()), Attr4::SpaceUsed(space_used), Attr4::TimeAccess(atime), Attr4::TimeMetadata(ctime), Attr4::TimeModify(mtime)])?;
        Ok(Self { deviceid, stateid, fh_vers, attributes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::Attr4;

    fn ds(n: u8, efficiency: u32) -> FfDataServer4 {
        FfDataServer4 { deviceid: [n; 16], efficiency, stateid: Stateid4::ANONYMOUS, fh_vers: vec![vec![n, 3], vec![n, 4]], user: "1000".to_owned(), group: "100".to_owned() }
    }

    #[test]
    fn an_unstriped_mirror_holds_every_offset() {
        let mirror = FfMirror4 { data_servers: vec![ds(1, 0)] };
        // The stripe unit does not matter with one data server, even zero.
        for unit in [0, 4096] {
            let at = mirror.locate(unit, 123_456).unwrap();
            assert_eq!((at.index, at.ds_offset, at.remaining_in_stripe_unit), (0, 123_456, u64::MAX));
        }
        assert!(FfMirror4 { data_servers: vec![] }.locate(4096, 0).is_none());
    }

    #[test]
    fn a_striped_mirror_maps_sparsely() {
        let mirror = FfMirror4 { data_servers: vec![ds(1, 0), ds(2, 0), ds(3, 0)] };
        for (offset, index) in [(0u64, 0usize), (4095, 0), (4096, 1), (8192, 2), (12288, 0), (4096 * 4 + 7, 1)] {
            let at = mirror.locate(4096, offset).unwrap();
            assert_eq!(at.index, index, "offset {offset}");
            assert_eq!(at.ds_offset, offset, "the storage device uses the file's own offset");
        }
        assert_eq!(mirror.locate(4096, 4096 + 96).unwrap().remaining_in_stripe_unit, 4000);
        assert!(mirror.locate(0, 0).is_none(), "a striped mirror needs a stripe unit");
    }

    #[test]
    fn the_most_efficient_mirror_is_preferred() {
        let layout = FfLayout4 { stripe_unit: 0, mirrors: vec![FfMirror4 { data_servers: vec![ds(1, 10)] }, FfMirror4 { data_servers: vec![] }, FfMirror4 { data_servers: vec![ds(2, 90)] }], flags: 0, stats_collect_hint: 0 };
        assert_eq!(layout.most_efficient_mirror().unwrap().0, 2);
        assert!(FfLayout4 { stripe_unit: 0, mirrors: vec![], flags: 0, stats_collect_hint: 0 }.most_efficient_mirror().is_none());
        assert_eq!(ds(7, 0).fh_for_version(1), Some(&[7, 4][..]));
        assert_eq!(ds(7, 0).fh_for_version(2), None);
    }

    #[test]
    fn bodies_round_trip() {
        let layout = FfLayout4 { stripe_unit: 65536, mirrors: vec![FfMirror4 { data_servers: vec![ds(1, 5), ds(2, 6)] }], flags: FF_FLAGS_NO_LAYOUTCOMMIT, stats_collect_hint: 30 };
        assert_eq!(FfLayout4::decode_body(&layout.encode_body().unwrap()).unwrap(), layout);

        let device = FfDeviceAddr4 {
            netaddrs: vec![Netaddr4 { netid: "tcp".to_owned(), addr: "192.0.2.7.8.1".to_owned() }],
            versions: vec![FfDeviceVersions4 { version: 3, minorversion: 0, rsize: 1 << 20, wsize: 1 << 20, tightly_coupled: false }, FfDeviceVersions4 { version: 4, minorversion: 2, rsize: 1 << 20, wsize: 1 << 20, tightly_coupled: true }],
        };
        assert_eq!(FfDeviceAddr4::decode_body(&device.encode_body().unwrap()).unwrap(), device);

        let ret = FfLayoutReturn4 { ioerr_report: vec![FfIoErr4 { offset: 0, length: 4096, stateid: Stateid4::ANONYMOUS, errors: vec![DeviceError4 { deviceid: [1; 16], status: 5, opnum: 38 }] }], iostats_report: vec![] };
        assert_eq!(FfLayoutReturn4::decode_body(&ret.encode_body().unwrap()).unwrap(), ret);

        for hint in [FfLayoutHint4 { mirrors: Some(3) }, FfLayoutHint4 { mirrors: None }] {
            assert_eq!(FfLayoutHint4::decode_body(&hint.encode_body().unwrap()).unwrap(), hint);
        }

        let wcc = FfLayoutWcc4 { mirrors: vec![FfMirrorWcc4 { data_servers: vec![FfDataServerWcc4 { deviceid: [1; 16], stateid: Stateid4::ANONYMOUS, fh_vers: vec![vec![9]], attributes: Fattr4::from_attrs([Attr4::Size(4096), Attr4::Change(7)]).unwrap() }] }] };
        assert_eq!(FfLayoutWcc4::decode_body(&wcc.encode_body().unwrap()).unwrap(), wcc);
    }

    /// A layout as the Linux server sends it for a file owned by root: the
    /// body's declared length stops two bytes into the last field.
    #[test]
    fn a_layout_from_the_linux_server_decodes_though_cut_short() {
        let fh = [0xfa; 36];
        let mut body = Vec::new();
        body.extend_from_slice(&[0; 8]); // stripe unit
        body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]); // one mirror, one data server
        body.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // device ID
        body.extend_from_slice(&[0, 0, 0, 1]); // efficiency
        body.extend_from_slice(&[0; 16]); // stateid
        body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 36]); // one filehandle, of 36 bytes
        body.extend_from_slice(&fh);
        body.extend_from_slice(&[0, 0, 0, 1, b'1', 0, 0, 0]); // user "1"
        body.extend_from_slice(&[0, 0, 0, 1, b'0', 0, 0, 0]); // group "0"
        body.extend_from_slice(&[0, 0, 0, 7]); // flags
        let whole = [body.as_slice(), &[0, 0, 0, 30]].concat(); // and a hint of 30 seconds

        let data_server = FfDataServer4 { deviceid: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], efficiency: 1, stateid: Stateid4::ANONYMOUS, fh_vers: vec![fh.to_vec()], user: "1".to_owned(), group: "0".to_owned() };
        let expected = |stats_collect_hint| FfLayout4 { stripe_unit: 0, mirrors: vec![FfMirror4 { data_servers: vec![data_server.clone()] }], flags: 7, stats_collect_hint };
        assert_eq!(FfLayout4::decode_body(&whole).unwrap(), expected(30), "as RFC 8435 has it");
        // Two bytes into the hint, as captured; one byte in; none of it.
        for cut in [2, 1, 0] {
            assert_eq!(FfLayout4::decode_body(&[body.as_slice(), &[0, 0][..cut]].concat()).unwrap(), expected(0), "{cut} bytes of the hint");
        }
        // Up to four bytes past the end, which the same miscount leaves
        // when the strings are longer; no more than that.
        assert_eq!(FfLayout4::decode_body(&[whole.as_slice(), &[0xee; 4]].concat()).unwrap(), expected(30));
        assert!(FfLayout4::decode_body(&[whole.as_slice(), &[0xee; 5]].concat()).is_err());
        // Anything missing before the hint is still an error.
        assert!(FfLayout4::decode_body(&body[..body.len() - 1]).is_err(), "cut inside the flags");
        assert!(FfLayout4::decode_body(&body[..40]).is_err());
    }

    /// A device address as the Linux server sends it: a few bytes follow
    /// the value.
    #[test]
    fn a_device_address_from_the_linux_server_decodes_with_bytes_after_it() {
        let device = FfDeviceAddr4 { netaddrs: vec![Netaddr4 { netid: "tcp".to_owned(), addr: "192.0.2.10.8.1".to_owned() }], versions: vec![FfDeviceVersions4 { version: 3, minorversion: 0, rsize: 1 << 20, wsize: 1 << 20, tightly_coupled: false }] };
        let body = device.encode_body().unwrap();
        // The server counts 16 bytes and both strings, 33; XDR takes 28.
        for slack in [0, 5, 8] {
            assert_eq!(FfDeviceAddr4::decode_body(&[body.as_slice(), &[0xee; 8][..slack]].concat()).unwrap(), device, "{slack} bytes after");
        }
        assert!(FfDeviceAddr4::decode_body(&[body.as_slice(), &[0xee; 9]].concat()).is_err());
        assert!(FfDeviceAddr4::decode_body(&body[..body.len() - 4]).is_err(), "cut short");
    }

    #[test]
    fn tie_breaking_validation_and_rfc9766_table1_wcc_attrs() {
        // Tie breaking prefers the FIRST mirror, and striped mirrors use min efficiency.
        let layout = FfLayout4 {
            stripe_unit: 4096,
            mirrors: vec![
                FfMirror4 { data_servers: vec![ds(1, 50), ds(2, 10)] }, // min = 10
                FfMirror4 { data_servers: vec![ds(3, 50)] },            // min = 50 (first winner)
                FfMirror4 { data_servers: vec![ds(4, 50)] },            // min = 50 (tie)
            ],
            flags: FF_FLAGS_NO_LAYOUTCOMMIT | FF_FLAGS_NO_IO_THRU_MDS | FF_FLAGS_NO_READ_IO | FF_FLAGS_WRITE_ONE_MIRROR,
            stats_collect_hint: 0,
        };
        assert_eq!(layout.most_efficient_mirror().unwrap().0, 1);
        assert!(layout.is_valid() && layout.no_layoutcommit() && layout.no_io_thru_mds() && layout.no_read_io() && layout.write_one_mirror());
        assert_eq!(layout.locate_all_mirrors(4096).len(), 3);
        assert_eq!((ds(1, 0).parse_uid(), ds(1, 0).parse_gid()), (Some(1000), Some(100)));

        // FfDeviceVersions4 validation.
        assert!(FfDeviceVersions4 { version: 3, minorversion: 0, rsize: 4096, wsize: 4096, tightly_coupled: false }.is_valid());
        assert!(!FfDeviceVersions4 { version: 3, minorversion: 1, rsize: 4096, wsize: 4096, tightly_coupled: false }.is_valid());
        assert!(!FfDeviceVersions4 { version: 4, minorversion: 2, rsize: 0, wsize: 4096, tightly_coupled: true }.is_valid());

        // RFC 9766 Table 1 WCC attribute builder encodes all 8 required attributes.
        let t = NfsTime4 { seconds: 1_700_000_000, nseconds: 123 };
        let wcc = FfDataServerWcc4::from_wcc_attrs([9; 16], Stateid4::ANONYMOUS, vec![vec![1, 2]], 8192, 8192, 0o644, 1000, 100, t, t, t).unwrap();
        let attrs = wcc.attributes.attrs().unwrap();
        assert_eq!(attrs.len(), 8);
        assert!(attrs.contains(&Attr4::Owner("1000".to_owned())));
        assert!(attrs.contains(&Attr4::OwnerGroup("100".to_owned())));
        assert!(attrs.contains(&Attr4::SpaceUsed(8192)));
    }
}
