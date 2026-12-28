//! Parallel NFS: what a layout says and where it points.
//!
//! A pNFS layout tells a client how to reach a file's data without going
//! through the metadata server. The protocol carries each layout, device
//! address, layout update, layout return and layout hint as an opaque body
//! whose encoding depends on the layout type. This module decodes and
//! encodes those bodies for every layout type the RFCs define:
//!
//! | Layout type | Module | Specification |
//! |---|---|---|
//! | NFSv4.1 files | [`files`] | RFC 8881 sec. 13 |
//! | Flexible files | [`flexfiles`] | RFC 8435, RFC 9766 |
//! | Block volumes | [`block`] | RFC 5663 |
//! | SCSI volumes | [`scsi`] | RFC 8154, RFC 9561 |
//! | OSD2 objects | [`objects`] | RFC 5664 |
//!
//! Start from what an operation returned: [`Layout4::decode_body`] for a
//! segment of a LAYOUTGET reply, [`DeviceAddr4::decode_body`] for a
//! GETDEVICEINFO reply. The file and flexible-file layouts also answer the
//! question a client actually has -- which server, which filehandle, which
//! offset -- through [`files::FileLayout4::locate`] and
//! [`flexfiles::FfMirror4::locate`].

pub mod block;
pub mod files;
pub mod flexfiles;
pub mod objects;
pub mod scsi;

use crate::wire::Netaddr4;
use crate::wire_v41::{DeviceAddr4, Layout4, LayoutHint4, LayoutReturnFile4, LayoutType4, LayoutUpdate4};
use crate::xdr::{XdrDecode, XdrEncode, bytes_left_over, decode_exact, decode_prefix, encode_to_vec};

/// The addresses of one data server (`multipath_list4`, RFC 8881
/// sec. 13.5): any of them reaches the same server.
pub type MultipathList4 = Vec<Netaddr4>;

/// Decode a layout-type-specific body that must hold exactly one `T`.
pub(crate) fn from_body<T: XdrDecode>(body: &[u8]) -> onc_xdr::Result<T> {
    decode_exact(body, |d| T::decode(d))
}

/// Decode a layout-type-specific body that begins with one `T`, and return
/// the bytes after it: for the bodies a real server pads.
pub(crate) fn from_body_prefix<T: XdrDecode>(body: &[u8]) -> onc_xdr::Result<(T, &[u8])> {
    decode_prefix(body, |d| T::decode(d))
}

/// Encode a layout-type-specific body.
pub(crate) fn to_body<T: XdrEncode>(value: &T) -> onc_xdr::Result<Vec<u8>> {
    encode_to_vec(|e| value.encode(e))
}

/// Gives a body type its public `from_bytes` and `to_bytes`.
macro_rules! body_codec {
    ($($t:ty),+ $(,)?) => {$(
        impl $t {
            /// Decode from the opaque body the protocol carries it in.
            ///
            /// # Errors
            ///
            /// Returns an error when the body is not a well-formed value of
            /// this type, or holds bytes beyond one.
            pub fn decode_body(body: &[u8]) -> onc_xdr::Result<Self> {
                $crate::pnfs::from_body(body)
            }

            /// Encode as the opaque body the protocol carries it in.
            ///
            /// # Errors
            ///
            /// Returns `Error::ObjectTooLarge` when a length does not fit
            /// XDR's 32-bit count.
            pub fn encode_body(&self) -> onc_xdr::Result<Vec<u8>> {
                $crate::pnfs::to_body(self)
            }
        }
    )+};
}
pub(crate) use body_codec;

/// A layout segment's body (`loc_body`), decoded by its layout type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutBody {
    /// NFSv4.1 files.
    Files(files::FileLayout4),
    /// Flexible files.
    FlexFiles(flexfiles::FfLayout4),
    /// Block volumes.
    Block(block::BlockLayout4),
    /// SCSI volumes.
    Scsi(scsi::ScsiLayout4),
    /// OSD2 objects.
    Objects(objects::OsdLayout4),
}

impl LayoutBody {
    /// The layout type of this body.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::Files(_) => LayoutType4::NfsV41Files,
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
            Self::Block(_) => LayoutType4::BlockVolume,
            Self::Scsi(_) => LayoutType4::Scsi,
            Self::Objects(_) => LayoutType4::Osd2Objects,
        }
    }

    /// Decode `body` as a layout of type `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidEnumValue` carrying the type number for a
    /// layout type this crate does not know, and a decode error for a body
    /// that is not a well-formed layout of its type.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        Ok(match layout_type {
            LayoutType4::NfsV41Files => Self::Files(from_body(body)?),
            LayoutType4::FlexFiles => Self::FlexFiles(flexfiles::FfLayout4::decode_body(body)?),
            LayoutType4::BlockVolume => Self::Block(from_body(body)?),
            LayoutType4::Scsi => Self::Scsi(from_body(body)?),
            LayoutType4::Osd2Objects => Self::Objects(from_body(body)?),
            LayoutType4::Unknown(other) => return Err(onc_xdr::Error::InvalidEnumValue(other)),
        })
    }

    /// Encode this body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::Files(v) => v.encode_body(),
            Self::FlexFiles(v) => v.encode_body(),
            Self::Block(v) => v.encode_body(),
            Self::Scsi(v) => v.encode_body(),
            Self::Objects(v) => v.encode_body(),
        }
    }
}

impl Layout4 {
    /// Decode this segment's body by its layout type.
    ///
    /// # Errors
    ///
    /// As [`LayoutBody::decode`].
    pub fn decode_body(&self) -> onc_xdr::Result<LayoutBody> {
        LayoutBody::decode(self.layout_type, &self.body)
    }
}

/// A device address's body (`da_addr_body`), decoded by its layout type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceAddrBody {
    /// NFSv4.1 files: the data servers and the stripe order.
    Files(files::FileLayoutDsAddr4),
    /// Flexible files: one storage device and the NFS versions it speaks.
    FlexFiles(flexfiles::FfDeviceAddr4),
    /// Block volumes: a volume topology.
    Block(block::BlockDeviceAddr4),
    /// SCSI volumes: a volume topology.
    Scsi(scsi::ScsiDeviceAddr4),
    /// OSD2 objects: one object storage device.
    Objects(objects::OsdDeviceAddr4),
}

impl DeviceAddrBody {
    /// The layout type of this device address.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::Files(_) => LayoutType4::NfsV41Files,
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
            Self::Block(_) => LayoutType4::BlockVolume,
            Self::Scsi(_) => LayoutType4::Scsi,
            Self::Objects(_) => LayoutType4::Osd2Objects,
        }
    }

    /// Decode `body` as a device address for `layout_type`.
    ///
    /// # Errors
    ///
    /// As [`LayoutBody::decode`].
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        Ok(match layout_type {
            LayoutType4::NfsV41Files => Self::Files(from_body(body)?),
            LayoutType4::FlexFiles => Self::FlexFiles(flexfiles::FfDeviceAddr4::decode_body(body)?),
            LayoutType4::BlockVolume => Self::Block(from_body(body)?),
            LayoutType4::Scsi => Self::Scsi(from_body(body)?),
            LayoutType4::Osd2Objects => Self::Objects(from_body(body)?),
            LayoutType4::Unknown(other) => return Err(onc_xdr::Error::InvalidEnumValue(other)),
        })
    }

    /// Encode this device address to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::Files(v) => v.encode_body(),
            Self::FlexFiles(v) => v.encode_body(),
            Self::Block(v) => v.encode_body(),
            Self::Scsi(v) => v.encode_body(),
            Self::Objects(v) => v.encode_body(),
        }
    }
}

impl DeviceAddr4 {
    /// Decode this address's body by its layout type.
    ///
    /// # Errors
    ///
    /// As [`LayoutBody::decode`].
    pub fn decode_body(&self) -> onc_xdr::Result<DeviceAddrBody> {
        DeviceAddrBody::decode(self.layout_type, &self.body)
    }
}

/// A `LAYOUTCOMMIT` update body (`lou_body` in `layoutupdate4`).
///
/// File and flexible-file layouts carry an empty body on `LAYOUTCOMMIT`
/// (RFC 8881 sec. 13.10, RFC 8435 sec. 10).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutCommitUpdateBody {
    /// NFSv4.1 files (empty `lou_body`).
    Files,
    /// Flexible files (empty `lou_body`).
    FlexFiles,
    /// Block volumes: committed extents.
    Block(block::BlockLayoutUpdate4),
    /// SCSI volumes: committed byte ranges.
    Scsi(scsi::ScsiLayoutUpdate4),
    /// OSD2 objects: delta space used and I/O error flag.
    Objects(objects::OsdLayoutUpdate4),
}

impl LayoutCommitUpdateBody {
    /// The layout type of this update body.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::Files => LayoutType4::NfsV41Files,
            Self::FlexFiles => LayoutType4::FlexFiles,
            Self::Block(_) => LayoutType4::BlockVolume,
            Self::Scsi(_) => LayoutType4::Scsi,
            Self::Objects(_) => LayoutType4::Osd2Objects,
        }
    }

    /// Decode a `LAYOUTCOMMIT` `lou_body` for `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown layout type or malformed body.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        Ok(match layout_type {
            LayoutType4::NfsV41Files => {
                if !body.is_empty() {
                    return Err(bytes_left_over());
                }
                Self::Files
            },
            LayoutType4::FlexFiles => {
                if !body.is_empty() {
                    return Err(bytes_left_over());
                }
                Self::FlexFiles
            },
            LayoutType4::BlockVolume => Self::Block(from_body(body)?),
            LayoutType4::Scsi => Self::Scsi(from_body(body)?),
            LayoutType4::Osd2Objects => Self::Objects(from_body(body)?),
            LayoutType4::Unknown(other) => return Err(onc_xdr::Error::InvalidEnumValue(other)),
        })
    }

    /// Encode this `LAYOUTCOMMIT` body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::Files | Self::FlexFiles => Ok(Vec::new()),
            Self::Block(v) => v.encode_body(),
            Self::Scsi(v) => v.encode_body(),
            Self::Objects(v) => v.encode_body(),
        }
    }
}

/// A `LAYOUTSTATS` update body (`lou_body` in `layoutupdate4`, RFC 7862
/// sec. 15.6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutStatsUpdateBody {
    /// Flexible files latency statistics (RFC 8435 sec. 9.2.2).
    FlexFiles(flexfiles::FfLayoutUpdate4),
}

impl LayoutStatsUpdateBody {
    /// The layout type of this statistics body.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
        }
    }

    /// Decode a `LAYOUTSTATS` `lou_body` for `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidEnumValue` when `layout_type` defines no
    /// `LAYOUTSTATS` body, or a decode error for malformed XDR.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        match layout_type {
            LayoutType4::FlexFiles => Ok(Self::FlexFiles(from_body(body)?)),
            other => Err(onc_xdr::Error::InvalidEnumValue(other.as_u32())),
        }
    }

    /// Encode this `LAYOUTSTATS` body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::FlexFiles(v) => v.encode_body(),
        }
    }
}

impl LayoutUpdate4 {
    /// Decode `self.body` as a `LAYOUTCOMMIT` update body.
    ///
    /// # Errors
    ///
    /// As [`LayoutCommitUpdateBody::decode`].
    pub fn decode_commit_body(&self) -> onc_xdr::Result<LayoutCommitUpdateBody> {
        LayoutCommitUpdateBody::decode(self.layout_type, &self.body)
    }

    /// Build a `LayoutUpdate4` from a typed `LAYOUTCOMMIT` body.
    ///
    /// # Errors
    ///
    /// As [`LayoutCommitUpdateBody::encode`].
    pub fn from_commit_body(body: &LayoutCommitUpdateBody) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: body.layout_type(), body: body.encode()? })
    }

    /// Decode `self.body` as a `LAYOUTSTATS` update body.
    ///
    /// # Errors
    ///
    /// As [`LayoutStatsUpdateBody::decode`].
    pub fn decode_stats_body(&self) -> onc_xdr::Result<LayoutStatsUpdateBody> {
        LayoutStatsUpdateBody::decode(self.layout_type, &self.body)
    }

    /// Build a `LayoutUpdate4` from a typed `LAYOUTSTATS` body.
    ///
    /// # Errors
    ///
    /// As [`LayoutStatsUpdateBody::encode`].
    pub fn from_stats_body(body: &LayoutStatsUpdateBody) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: body.layout_type(), body: body.encode()? })
    }
}

/// A `layout_hint` attribute body (`loh_body` in `layouthint4`).
///
/// The SCSI layout defines no creation hint (RFC 8154 sec. 2.4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutHintBody {
    /// NFSv4.1 files striping preferences (RFC 8881 sec. 13.12).
    Files(files::FileLayoutHint4),
    /// Flexible files mirror count preference (RFC 8435 sec. 12.1).
    FlexFiles(flexfiles::FfLayoutHint4),
    /// Block volume maximum I/O time (RFC 5663 sec. 2.3.4).
    Block(block::BlockLayoutHint4),
    /// OSD2 object placement preferences (RFC 5664 sec. 9.1).
    Objects(objects::OsdLayoutHint4),
}

impl LayoutHintBody {
    /// The layout type of this hint.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::Files(_) => LayoutType4::NfsV41Files,
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
            Self::Block(_) => LayoutType4::BlockVolume,
            Self::Objects(_) => LayoutType4::Osd2Objects,
        }
    }

    /// Decode a `layout_hint` body for `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidEnumValue` for `LayoutType4::Scsi` (which has no
    /// hint per RFC 8154 sec. 2.4.9) or unknown layout types.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        Ok(match layout_type {
            LayoutType4::NfsV41Files => Self::Files(from_body(body)?),
            LayoutType4::FlexFiles => Self::FlexFiles(from_body(body)?),
            LayoutType4::BlockVolume => Self::Block(from_body(body)?),
            LayoutType4::Osd2Objects => Self::Objects(from_body(body)?),
            other => return Err(onc_xdr::Error::InvalidEnumValue(other.as_u32())),
        })
    }

    /// Encode this hint body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::Files(v) => v.encode_body(),
            Self::FlexFiles(v) => v.encode_body(),
            Self::Block(v) => v.encode_body(),
            Self::Objects(v) => v.encode_body(),
        }
    }
}

impl LayoutHint4 {
    /// Decode this hint's body by its layout type.
    ///
    /// # Errors
    ///
    /// As [`LayoutHintBody::decode`].
    pub fn decode_body(&self) -> onc_xdr::Result<LayoutHintBody> {
        LayoutHintBody::decode(self.layout_type, &self.body)
    }

    /// Build a `LayoutHint4` from a typed hint body.
    ///
    /// # Errors
    ///
    /// As [`LayoutHintBody::encode`].
    pub fn from_body(body: &LayoutHintBody) -> onc_xdr::Result<Self> {
        Ok(Self { layout_type: body.layout_type(), body: body.encode()? })
    }
}

/// A `LAYOUTRETURN` file body (`lrf_body` in `layoutreturn_file4`).
///
/// File, block, and SCSI layouts carry an empty `lrf_body`; flexible-file and
/// OSD2 layouts carry error/statistics reports.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutReturnBody {
    /// NFSv4.1 files (empty `lrf_body`).
    Files,
    /// Block volumes (empty `lrf_body`).
    Block,
    /// SCSI volumes (empty `lrf_body`).
    Scsi,
    /// Flexible files error and I/O stats report (RFC 8435 sec. 9.3).
    FlexFiles(flexfiles::FfLayoutReturn4),
    /// OSD2 objects error report (RFC 5664 sec. 8.3).
    Objects(objects::OsdLayoutReturn4),
}

impl LayoutReturnBody {
    /// The layout type of this return body.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::Files => LayoutType4::NfsV41Files,
            Self::Block => LayoutType4::BlockVolume,
            Self::Scsi => LayoutType4::Scsi,
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
            Self::Objects(_) => LayoutType4::Osd2Objects,
        }
    }

    /// An empty `lrf_body` suitable for returning a layout of `layout_type`
    /// with no errors or statistics to report.
    ///
    /// File, block, and SCSI layouts use zero bytes; flexible-file and OSD2
    /// layouts encode their empty report structures (8 and 4 zero bytes
    /// respectively, RFC 8435 sec. 9.3 and RFC 5664 sec. 8.3).
    #[must_use]
    pub fn empty_for(layout_type: LayoutType4) -> Vec<u8> {
        match layout_type {
            LayoutType4::FlexFiles => flexfiles::FfLayoutReturn4::default().encode_body().unwrap_or_default(),
            LayoutType4::Osd2Objects => objects::OsdLayoutReturn4::default().encode_body().unwrap_or_default(),
            LayoutType4::NfsV41Files | LayoutType4::BlockVolume | LayoutType4::Scsi | LayoutType4::Unknown(_) => Vec::new(),
        }
    }

    /// Decode a `LAYOUTRETURN` `lrf_body` for `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown layout type or malformed body.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        Ok(match layout_type {
            LayoutType4::NfsV41Files => {
                if !body.is_empty() {
                    return Err(bytes_left_over());
                }
                Self::Files
            },
            LayoutType4::BlockVolume => {
                if !body.is_empty() {
                    return Err(bytes_left_over());
                }
                Self::Block
            },
            LayoutType4::Scsi => {
                if !body.is_empty() {
                    return Err(bytes_left_over());
                }
                Self::Scsi
            },
            LayoutType4::FlexFiles => Self::FlexFiles(from_body(body)?),
            LayoutType4::Osd2Objects => Self::Objects(from_body(body)?),
            LayoutType4::Unknown(other) => return Err(onc_xdr::Error::InvalidEnumValue(other)),
        })
    }

    /// Encode this return body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::Files | Self::Block | Self::Scsi => Ok(Vec::new()),
            Self::FlexFiles(v) => v.encode_body(),
            Self::Objects(v) => v.encode_body(),
        }
    }
}

impl LayoutReturnFile4 {
    /// Decode `self.body` for `layout_type`.
    ///
    /// # Errors
    ///
    /// As [`LayoutReturnBody::decode`].
    pub fn decode_body(&self, layout_type: LayoutType4) -> onc_xdr::Result<LayoutReturnBody> {
        LayoutReturnBody::decode(layout_type, &self.body)
    }
}

/// A `LAYOUT_WCC` body (`lowa_body`, RFC 9766 sec. 3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutWccBody {
    /// Flexible files weak cache consistency attributes (RFC 9766 sec. 3.7).
    FlexFiles(flexfiles::FfLayoutWcc4),
}

impl LayoutWccBody {
    /// The layout type of this `LAYOUT_WCC` body.
    #[must_use]
    pub const fn layout_type(&self) -> LayoutType4 {
        match self {
            Self::FlexFiles(_) => LayoutType4::FlexFiles,
        }
    }

    /// Decode a `LAYOUT_WCC` `lowa_body` for `layout_type`.
    ///
    /// # Errors
    ///
    /// Returns `Error::InvalidEnumValue` for layout types that do not define
    /// a `LAYOUT_WCC` body.
    pub fn decode(layout_type: LayoutType4, body: &[u8]) -> onc_xdr::Result<Self> {
        match layout_type {
            LayoutType4::FlexFiles => Ok(Self::FlexFiles(from_body(body)?)),
            other => Err(onc_xdr::Error::InvalidEnumValue(other.as_u32())),
        }
    }

    /// Encode this `LAYOUT_WCC` body to XDR bytes.
    ///
    /// # Errors
    ///
    /// Returns `Error::ObjectTooLarge` when a length exceeds XDR's 32-bit count.
    pub fn encode(&self) -> onc_xdr::Result<Vec<u8>> {
        match self {
            Self::FlexFiles(v) => v.encode_body(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_v41::LayoutIoMode4;

    #[test]
    fn an_unknown_layout_type_is_reported_by_number() {
        assert!(matches!(LayoutBody::decode(LayoutType4::Unknown(77), &[]), Err(onc_xdr::Error::InvalidEnumValue(77))));
        assert!(matches!(DeviceAddrBody::decode(LayoutType4::Unknown(78), &[]), Err(onc_xdr::Error::InvalidEnumValue(78))));
    }

    #[test]
    fn a_segment_decodes_through_its_own_type() {
        let layout = files::FileLayout4 { deviceid: [7; 16], util: 4096, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![vec![1, 2, 3]] };
        let segment = Layout4 { offset: 0, length: u64::MAX, iomode: LayoutIoMode4::Read, layout_type: LayoutType4::NfsV41Files, body: layout.encode_body().unwrap() };
        assert_eq!(segment.decode_body().unwrap(), LayoutBody::Files(layout));
        // The same bytes are not a block layout.
        let wrong = Layout4 { layout_type: LayoutType4::BlockVolume, ..segment };
        assert!(wrong.decode_body().is_err());
    }

    #[test]
    fn layout_update_hint_return_and_wcc_bodies_round_trip() {
        // Commit updates (empty for Files/FlexFiles, typed for Block/Scsi/Objects).
        let files_u = LayoutUpdate4::from_commit_body(&LayoutCommitUpdateBody::Files).unwrap();
        assert_eq!(files_u.decode_commit_body().unwrap(), LayoutCommitUpdateBody::Files);
        assert!(LayoutCommitUpdateBody::decode(LayoutType4::NfsV41Files, &[1]).is_err());
        let scsi_u = LayoutUpdate4::from_commit_body(&LayoutCommitUpdateBody::Scsi(scsi::ScsiLayoutUpdate4 { commit_list: vec![scsi::ScsiRange4 { file_offset: 0, length: 4096 }] })).unwrap();
        assert_eq!(scsi_u.layout_type, LayoutType4::Scsi);
        assert_eq!(scsi_u.decode_commit_body().unwrap().layout_type(), LayoutType4::Scsi);

        // LayoutHint rejects Scsi (RFC 8154 sec. 2.4.9) and round-trips Files/FlexFiles/Block/Objects.
        assert!(LayoutHintBody::decode(LayoutType4::Scsi, &[]).is_err());
        let hint = LayoutHint4::from_body(&LayoutHintBody::FlexFiles(flexfiles::FfLayoutHint4 { mirrors: Some(2) })).unwrap();
        assert_eq!(hint.decode_body().unwrap(), LayoutHintBody::FlexFiles(flexfiles::FfLayoutHint4 { mirrors: Some(2) }));

        // LayoutReturn empty_for sizes: 0 for Files/Block/Scsi, 8 for FlexFiles, 4 for Objects.
        assert_eq!(LayoutReturnBody::empty_for(LayoutType4::NfsV41Files), []);
        assert_eq!(LayoutReturnBody::empty_for(LayoutType4::FlexFiles).len(), 8);
        assert_eq!(LayoutReturnBody::empty_for(LayoutType4::Osd2Objects).len(), 4);
        let ret = LayoutReturnFile4 { offset: 0, length: u64::MAX, stateid: crate::wire::Stateid4::ANONYMOUS, body: LayoutReturnBody::empty_for(LayoutType4::FlexFiles) };
        assert_eq!(ret.decode_body(LayoutType4::FlexFiles).unwrap(), LayoutReturnBody::FlexFiles(flexfiles::FfLayoutReturn4::default()));

        // LayoutWccBody round-trips FlexFiles and rejects others.
        let wcc = LayoutWccBody::FlexFiles(flexfiles::FfLayoutWcc4::default());
        assert_eq!(LayoutWccBody::decode(LayoutType4::FlexFiles, &wcc.encode().unwrap()).unwrap(), wcc);
        assert!(LayoutWccBody::decode(LayoutType4::NfsV41Files, &[]).is_err());
    }
}
