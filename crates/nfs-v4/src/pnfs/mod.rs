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
use crate::wire_v41::{DeviceAddr4, Layout4, LayoutType4};
use crate::xdr::{XdrDecode, XdrEncode, decode_exact, decode_prefix, encode_to_vec};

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
}
