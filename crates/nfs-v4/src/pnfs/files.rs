//! The NFSv4.1 file layout (`LAYOUT4_NFSV4_1_FILES`, [RFC 8881] sec. 13).
//!
//! A file layout stripes a file across NFSv4.1 data servers. The layout
//! ([`FileLayout4`]) names a device and the filehandles to use; the device
//! address ([`FileLayoutDsAddr4`]) lists the data servers and the order the
//! stripes visit them in. [`FileLayout4::locate`] combines the two.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881

use std::io::{Read, Write};

use crate::pnfs::{MultipathList4, body_codec};
use crate::wire_v41::DeviceId4;
use crate::xdr::{Dec, Enc, XdrDecode, XdrEncode};

/// Bits of `nfl_util4` that hold flags (`NFL4_UFLG_MASK`).
pub const NFL4_UFLG_MASK: u32 = 0x0000_003F;
/// Data-server files are packed with no holes (`NFL4_UFLG_DENSE`).
pub const NFL4_UFLG_DENSE: u32 = 0x0000_0001;
/// COMMIT goes to the metadata server, not the data servers
/// (`NFL4_UFLG_COMMIT_THRU_MDS`).
pub const NFL4_UFLG_COMMIT_THRU_MDS: u32 = 0x0000_0002;
/// `IO_ADVISE` goes to the metadata server
/// (`NFL42_UFLG_IO_ADVISE_THRU_MDS`, RFC 7862 sec. 15.5.6).
pub const NFL42_UFLG_IO_ADVISE_THRU_MDS: u32 = 0x0000_0004;
/// Bits of `nfl_util4` that hold the stripe unit size
/// (`NFL4_UFLG_STRIPE_UNIT_SIZE_MASK`).
pub const NFL4_UFLG_STRIPE_UNIT_SIZE_MASK: u32 = 0xFFFF_FFC0;
/// Minimum non-zero stripe unit size in bytes (RFC 8881 sec. 13.3: low 6 bits
/// are flags, so stripe unit size is a non-zero multiple of 64).
pub const NFL4_MIN_STRIPE_UNIT_SIZE: u32 = 64;

/// The hint cares about dense packing (`NFLH4_CARE_DENSE`).
pub const NFLH4_CARE_DENSE: u32 = NFL4_UFLG_DENSE;
/// The hint cares about committing through the metadata server.
pub const NFLH4_CARE_COMMIT_THRU_MDS: u32 = NFL4_UFLG_COMMIT_THRU_MDS;
/// The hint cares about `IO_ADVISE` through the metadata server.
pub const NFL42_CARE_IO_ADVISE_THRU_MDS: u32 = NFL42_UFLG_IO_ADVISE_THRU_MDS;
/// The hint cares about the stripe unit size.
pub const NFLH4_CARE_STRIPE_UNIT_SIZE: u32 = 0x0000_0040;
/// The hint cares about the stripe count.
pub const NFLH4_CARE_STRIPE_COUNT: u32 = 0x0000_0080;

/// A file layout segment (`nfsv4_1_file_layout4`), the `loc_body` of a
/// layout of type `LAYOUT4_NFSV4_1_FILES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLayout4 {
    /// The device whose address lists the data servers.
    pub deviceid: DeviceId4,
    /// The stripe unit size in the high 26 bits and `NFL4_UFLG_*` flags in
    /// the low 6 (`nfl_util4`).
    pub util: u32,
    /// Which entry of the device's stripe order the first stripe unit uses.
    pub first_stripe_index: u32,
    /// File offset the striping pattern starts at.
    pub pattern_offset: u64,
    /// Filehandles for the data servers. Empty: use the filehandle the
    /// metadata server gave. One: use it everywhere. Otherwise one per data
    /// server (sparse packing) or one per stripe-order entry (dense).
    pub fh_list: Vec<Vec<u8>>,
}

/// Where the data servers are and in what order stripes visit them
/// (`nfsv4_1_file_layout_ds_addr4`), the `da_addr_body` of a file-layout
/// device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLayoutDsAddr4 {
    /// For each position in the stripe pattern, an index into
    /// `multipath_ds_list`.
    pub stripe_indices: Vec<u32>,
    /// The data servers, each with every address it can be reached at.
    pub multipath_ds_list: Vec<MultipathList4>,
}

/// A preference for how a new file is striped
/// (`nfsv4_1_file_layouthint4`), the `loh_body` of a file-layout hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLayoutHint4 {
    /// `NFLH4_CARE_*` bits: which of the other fields matter.
    pub care: u32,
    /// The wanted stripe unit size and flags, as `nfl_util4`.
    pub util: u32,
    /// The wanted number of stripes.
    pub stripe_count: u32,
}

impl XdrEncode for FileLayout4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.fixed(&self.deviceid);
        e.u32(self.util);
        e.u32(self.first_stripe_index);
        e.u64(self.pattern_offset);
        e.list(&self.fh_list, |e, fh| e.opaque(fh));
    }
}

impl XdrDecode for FileLayout4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { deviceid: d.fixed()?, util: d.u32()?, first_stripe_index: d.u32()?, pattern_offset: d.u64()?, fh_list: d.list(Dec::opaque)? })
    }
}

impl XdrEncode for FileLayoutDsAddr4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.list(&self.stripe_indices, |e, i| e.u32(*i));
        e.list(&self.multipath_ds_list, |e, addrs| e.enc_list(addrs));
    }
}

impl XdrDecode for FileLayoutDsAddr4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { stripe_indices: d.list(Dec::u32)?, multipath_ds_list: d.list(Dec::dec_list)? })
    }
}

impl XdrEncode for FileLayoutHint4 {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>) {
        e.u32(self.care);
        e.u32(self.util);
        e.u32(self.stripe_count);
    }
}

impl XdrDecode for FileLayoutHint4 {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self> {
        Ok(Self { care: d.u32()?, util: d.u32()?, stripe_count: d.u32()? })
    }
}

body_codec!(FileLayout4, FileLayoutDsAddr4, FileLayoutHint4);

/// Which filehandle a stripe unit is read or written through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripeFh<'a> {
    /// The filehandle the metadata server gave for the file: the layout
    /// lists none.
    FromMetadataServer,
    /// This filehandle from the layout.
    Listed(&'a [u8]),
}

/// Where one stripe unit of a file lives (RFC 8881 sec. 13.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripeLocation<'a> {
    /// The data server, as an index into the device's `multipath_ds_list`.
    pub ds_index: u32,
    /// The data server's addresses; any one reaches it.
    pub addresses: &'a [crate::wire::Netaddr4],
    /// The filehandle to use on it.
    pub fh: StripeFh<'a>,
    /// The offset to use on it for the file offset asked about.
    pub ds_offset: u64,
    /// Bytes from that offset to the end of the stripe unit. I/O past this
    /// belongs to the next stripe unit, on another server.
    pub remaining_in_stripe_unit: u64,
}

impl FileLayoutHint4 {
    /// The wanted stripe unit size in bytes.
    #[must_use]
    pub const fn stripe_unit(&self) -> u32 {
        self.util & NFL4_UFLG_STRIPE_UNIT_SIZE_MASK
    }

    /// Whether the hint requests dense packing (`NFL4_UFLG_DENSE`).
    #[must_use]
    pub const fn is_dense(&self) -> bool {
        self.util & NFL4_UFLG_DENSE != 0
    }

    /// Whether the hint requests committing through the metadata server.
    #[must_use]
    pub const fn commit_through_mds(&self) -> bool {
        self.util & NFL4_UFLG_COMMIT_THRU_MDS != 0
    }

    /// Whether the hint requests `IO_ADVISE` through the metadata server.
    #[must_use]
    pub const fn io_advise_through_mds(&self) -> bool {
        self.util & NFL42_UFLG_IO_ADVISE_THRU_MDS != 0
    }

    /// Whether the hint specifies `care_bit` (`NFLH4_CARE_*` / `NFL42_CARE_*`).
    #[must_use]
    pub const fn cares(&self, care_bit: u32) -> bool {
        self.care & care_bit != 0
    }
}

/// Why a layout and a device address cannot be used together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileLayoutError {
    /// The layout's stripe unit size is zero.
    ZeroStripeUnit,
    /// The device lists no stripes.
    NoStripes,
    /// The offset is before the layout's pattern offset.
    BeforePattern,
    /// A stripe index names a data server the device does not list.
    BadStripeIndex,
    /// A data server has an empty multipath address list.
    EmptyMultipathList,
    /// The number of filehandles fits neither rule of RFC 8881
    /// sec. 13.4.2 or 13.4.3.
    BadFhCount,
    /// In a dense layout, two stripe positions on the same data server share
    /// the same filehandle (forbidden by RFC 8881 sec. 13.3).
    DuplicateDenseFh,
}

impl std::fmt::Display for FileLayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ZeroStripeUnit => "the file layout's stripe unit size is zero",
            Self::NoStripes => "the file layout's device lists no stripes",
            Self::BeforePattern => "the offset is before the file layout's pattern offset",
            Self::BadStripeIndex => "a stripe index names a data server the device does not list",
            Self::EmptyMultipathList => "a data server's multipath address list is empty",
            Self::BadFhCount => "the file layout's filehandle count matches neither packing rule",
            Self::DuplicateDenseFh => "dense file layout reuses the same filehandle on one data server",
        })
    }
}

impl std::error::Error for FileLayoutError {}

impl FileLayout4 {
    /// The stripe unit size in bytes: `nfl_util` without its flag bits.
    #[must_use]
    pub const fn stripe_unit(&self) -> u32 {
        self.util & NFL4_UFLG_STRIPE_UNIT_SIZE_MASK
    }

    /// Whether data-server files are densely packed (`NFL4_UFLG_DENSE`).
    #[must_use]
    pub const fn is_dense(&self) -> bool {
        self.util & NFL4_UFLG_DENSE != 0
    }

    /// Whether COMMIT must go to the metadata server
    /// (`NFL4_UFLG_COMMIT_THRU_MDS`).
    #[must_use]
    pub const fn commit_through_mds(&self) -> bool {
        self.util & NFL4_UFLG_COMMIT_THRU_MDS != 0
    }

    /// Whether `IO_ADVISE` must go to the metadata server
    /// (`NFL42_UFLG_IO_ADVISE_THRU_MDS`, RFC 7862 sec. 15.5.6).
    #[must_use]
    pub const fn io_advise_through_mds(&self) -> bool {
        self.util & NFL42_UFLG_IO_ADVISE_THRU_MDS != 0
    }

    /// Validate that this layout and `device` satisfy all structural
    /// invariants of RFC 8881 sec. 13.3–13.4.
    ///
    /// # Errors
    ///
    /// Returns the first [`FileLayoutError`] violated.
    pub fn validate(&self, device: &FileLayoutDsAddr4) -> Result<(), FileLayoutError> {
        if self.stripe_unit() == 0 {
            return Err(FileLayoutError::ZeroStripeUnit);
        }
        if device.stripe_indices.is_empty() {
            return Err(FileLayoutError::NoStripes);
        }
        for &ds_index in &device.stripe_indices {
            let addrs = device.multipath_ds_list.get(ds_index as usize).ok_or(FileLayoutError::BadStripeIndex)?;
            if addrs.is_empty() {
                return Err(FileLayoutError::EmptyMultipathList);
            }
        }
        let fh_count = self.fh_list.len();
        if self.is_dense() {
            if fh_count != device.stripe_indices.len() {
                return Err(FileLayoutError::BadFhCount);
            }
            // RFC 8881 sec. 13.3: dense layouts MUST NOT assign the same
            // filehandle to two stripe positions targeting the same DS.
            for (i, (&ds_i, fh_i)) in device.stripe_indices.iter().zip(&self.fh_list).enumerate() {
                for (&ds_k, fh_k) in device.stripe_indices.iter().zip(&self.fh_list).skip(i + 1) {
                    if ds_i == ds_k && fh_i == fh_k {
                        return Err(FileLayoutError::DuplicateDenseFh);
                    }
                }
            }
        } else if fh_count != 0 && fh_count != 1 && fh_count != device.multipath_ds_list.len() {
            return Err(FileLayoutError::BadFhCount);
        }
        Ok(())
    }

    /// Where the byte at `file_offset` lives, given the address of this
    /// layout's device.
    ///
    /// Follows RFC 8881 sec. 13.4: the stripe unit number picks an entry
    /// of the stripe order, which picks the data server; the packing
    /// decides the filehandle and the offset on that server.
    ///
    /// # Errors
    ///
    /// Returns a [`FileLayoutError`] when the layout and device address do
    /// not fit together -- which the RFC calls a fatal exception, and which
    /// a hostile or broken server can produce at will.
    pub fn locate<'a>(&'a self, device: &'a FileLayoutDsAddr4, file_offset: u64) -> Result<StripeLocation<'a>, FileLayoutError> {
        let stripe_unit = u64::from(self.stripe_unit());
        if stripe_unit == 0 {
            return Err(FileLayoutError::ZeroStripeUnit);
        }
        let stripe_count = device.stripe_indices.len() as u64;
        if stripe_count == 0 {
            return Err(FileLayoutError::NoStripes);
        }
        // Sec. 13.4.1.
        let relative = file_offset.checked_sub(self.pattern_offset).ok_or(FileLayoutError::BeforePattern)?;
        let stripe_unit_number = relative / stripe_unit;
        let within_unit = relative % stripe_unit;

        // Sec. 13.4.2 and 13.4.3: the same choice of server either way.
        // The sum is taken modulo stripe_count before adding, so it cannot
        // overflow.
        let j = (stripe_unit_number % stripe_count + u64::from(self.first_stripe_index) % stripe_count) % stripe_count;
        let j = usize::try_from(j).map_err(|_| FileLayoutError::BadStripeIndex)?;
        let ds_index = *device.stripe_indices.get(j).ok_or(FileLayoutError::BadStripeIndex)?;
        let addresses = device.multipath_ds_list.get(ds_index as usize).ok_or(FileLayoutError::BadStripeIndex)?;
        if addresses.is_empty() {
            return Err(FileLayoutError::EmptyMultipathList);
        }

        let fh_count = self.fh_list.len();
        let (fh, ds_offset) = if self.is_dense() {
            // Dense: one filehandle per stripe-order entry, and the data
            // file has no holes (sec. 13.4.4). Divide by stripe_count first
            // so stripe_unit * stripe_count cannot overflow u64.
            if fh_count != device.stripe_indices.len() {
                return Err(FileLayoutError::BadFhCount);
            }
            let fh = self.fh_list.get(j).ok_or(FileLayoutError::BadFhCount)?;
            (StripeFh::Listed(fh), (stripe_unit_number / stripe_count) * stripe_unit + within_unit)
        } else {
            // Sparse: the data server uses the file's own offsets.
            let fh = if fh_count == device.multipath_ds_list.len() {
                StripeFh::Listed(self.fh_list.get(ds_index as usize).ok_or(FileLayoutError::BadFhCount)?)
            } else if let [only] = self.fh_list.as_slice() {
                StripeFh::Listed(only)
            } else if fh_count == 0 {
                StripeFh::FromMetadataServer
            } else {
                return Err(FileLayoutError::BadFhCount);
            };
            (fh, file_offset)
        };

        Ok(StripeLocation { ds_index, addresses, fh, ds_offset, remaining_in_stripe_unit: stripe_unit - within_unit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Netaddr4;

    fn addr(name: &str) -> Netaddr4 {
        Netaddr4 { netid: "tcp".to_owned(), addr: name.to_owned() }
    }

    /// The device of RFC 8881 sec. 13.4.2: seven addresses in three
    /// equivalence classes, visited in the order 2, 0, 1, 0.
    fn rfc_device() -> FileLayoutDsAddr4 {
        FileLayoutDsAddr4 { stripe_indices: vec![2, 0, 1, 0], multipath_ds_list: vec![vec![addr("A"), addr("B"), addr("C"), addr("D")], vec![addr("E")], vec![addr("F"), addr("G")]] }
    }

    /// RFC 8881 sec. 13.4.2: first stripe index 2, filehandles
    /// {0x36, 0x87, 0x67}; SU0 goes to {0x87, {E}} and SU1 to
    /// {0x36, {A,B,C,D}}.
    #[test]
    fn the_rfc_sparse_packing_example() {
        let device = rfc_device();
        let layout = FileLayout4 { deviceid: [0; 16], util: 4096, first_stripe_index: 2, pattern_offset: 0, fh_list: vec![vec![0x36], vec![0x87], vec![0x67]] };

        let su0 = layout.locate(&device, 0).unwrap();
        assert_eq!(su0.ds_index, 1);
        assert_eq!(su0.addresses, [addr("E")]);
        assert_eq!(su0.fh, StripeFh::Listed(&[0x87]));
        assert_eq!(su0.ds_offset, 0, "sparse packing keeps the file's offsets");

        let su1 = layout.locate(&device, 4096 + 10).unwrap();
        assert_eq!(su1.ds_index, 0);
        assert_eq!(su1.addresses.len(), 4);
        assert_eq!(su1.fh, StripeFh::Listed(&[0x36]));
        assert_eq!(su1.ds_offset, 4106);
        assert_eq!(su1.remaining_in_stripe_unit, 4086);
    }

    /// RFC 8881 sec. 13.4.3: the same device, filehandles
    /// {0x67, 0x37, 0x87, 0x36}; SU1 goes to {0x36, {A,B,C,D}} and SU3 to
    /// {0x37, {A,B,C,D}} -- the same server, different files.
    #[test]
    fn the_rfc_dense_packing_example() {
        let device = rfc_device();
        let layout = FileLayout4 { deviceid: [0; 16], util: 4096 | NFL4_UFLG_DENSE, first_stripe_index: 2, pattern_offset: 0, fh_list: vec![vec![0x67], vec![0x37], vec![0x87], vec![0x36]] };
        assert!(layout.is_dense());
        assert_eq!(layout.stripe_unit(), 4096);

        let su1 = layout.locate(&device, 4096).unwrap();
        assert_eq!((su1.ds_index, su1.fh), (0, StripeFh::Listed(&[0x36][..])));
        let su3 = layout.locate(&device, 3 * 4096).unwrap();
        assert_eq!((su3.ds_index, su3.fh), (0, StripeFh::Listed(&[0x37][..])));
    }

    /// RFC 8881 sec. 13.4.4: with three stripes of 4096 bytes, logical
    /// stripe units 0, 3, 6 are units 0, 1, 2 of the first data file.
    #[test]
    fn dense_packing_leaves_no_holes() {
        let device = FileLayoutDsAddr4 { stripe_indices: vec![0, 1, 2], multipath_ds_list: vec![vec![addr("a")], vec![addr("b")], vec![addr("c")]] };
        let layout = FileLayout4 { deviceid: [0; 16], util: 4096 | NFL4_UFLG_DENSE, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![vec![1], vec![2], vec![3]] };
        for (logical_unit, ds, unit_on_ds) in [(0u64, 0u32, 0u64), (3, 0, 1), (6, 0, 2), (1, 1, 0), (4, 1, 1), (7, 1, 2), (2, 2, 0), (5, 2, 1), (8, 2, 2)] {
            let at = layout.locate(&device, logical_unit * 4096 + 5).unwrap();
            assert_eq!(at.ds_index, ds, "unit {logical_unit}");
            assert_eq!(at.ds_offset, unit_on_ds * 4096 + 5, "unit {logical_unit}");
        }
    }

    #[test]
    fn the_filehandle_rules_of_sparse_packing() {
        let device = FileLayoutDsAddr4 { stripe_indices: vec![0, 1], multipath_ds_list: vec![vec![addr("a")], vec![addr("b")]] };
        let base = FileLayout4 { deviceid: [0; 16], util: 4096, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![] };
        // None listed: the metadata server's filehandle.
        assert_eq!(base.locate(&device, 0).unwrap().fh, StripeFh::FromMetadataServer);
        // One listed: used on every server.
        let one = FileLayout4 { fh_list: vec![vec![9]], ..base.clone() };
        assert_eq!(one.locate(&device, 4096).unwrap().fh, StripeFh::Listed(&[9]));
        // A count that fits no rule.
        let three = FileLayout4 { fh_list: vec![vec![1], vec![2], vec![3]], ..base };
        assert_eq!(three.locate(&device, 0), Err(FileLayoutError::BadFhCount));
    }

    #[test]
    fn a_pattern_offset_shifts_the_stripes() {
        let device = FileLayoutDsAddr4 { stripe_indices: vec![0, 1], multipath_ds_list: vec![vec![addr("a")], vec![addr("b")]] };
        let layout = FileLayout4 { deviceid: [0; 16], util: 4096, first_stripe_index: 0, pattern_offset: 1000, fh_list: vec![] };
        assert_eq!(layout.locate(&device, 999), Err(FileLayoutError::BeforePattern));
        assert_eq!(layout.locate(&device, 1000).unwrap().ds_index, 0);
        assert_eq!(layout.locate(&device, 1000 + 4096).unwrap().ds_index, 1);
    }

    #[test]
    fn a_malformed_layout_is_refused_not_trusted() {
        let device = rfc_device();
        let zero = FileLayout4 { deviceid: [0; 16], util: NFL4_UFLG_DENSE, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![] };
        assert_eq!(zero.locate(&device, 0), Err(FileLayoutError::ZeroStripeUnit));

        let layout = FileLayout4 { deviceid: [0; 16], util: 4096, first_stripe_index: u32::MAX, pattern_offset: 0, fh_list: vec![] };
        let empty = FileLayoutDsAddr4 { stripe_indices: vec![], multipath_ds_list: vec![] };
        assert_eq!(layout.locate(&empty, 0), Err(FileLayoutError::NoStripes));
        // A stripe index past the end of the server list.
        let dangling = FileLayoutDsAddr4 { stripe_indices: vec![5], multipath_ds_list: vec![vec![addr("a")]] };
        assert_eq!(layout.locate(&dangling, 0), Err(FileLayoutError::BadStripeIndex));
        // The largest offset and first stripe index do not overflow.
        assert!(layout.locate(&device, u64::MAX).is_ok());
    }

    #[test]
    fn bodies_round_trip() {
        let layout = FileLayout4 { deviceid: [3; 16], util: 8192 | NFL4_UFLG_COMMIT_THRU_MDS, first_stripe_index: 1, pattern_offset: 77, fh_list: vec![vec![1, 2, 3], vec![]] };
        assert!(layout.commit_through_mds());
        assert_eq!(FileLayout4::decode_body(&layout.encode_body().unwrap()).unwrap(), layout);
        let device = rfc_device();
        assert_eq!(FileLayoutDsAddr4::decode_body(&device.encode_body().unwrap()).unwrap(), device);
        let hint = FileLayoutHint4 { care: NFLH4_CARE_STRIPE_COUNT, util: 0, stripe_count: 4 };
        assert_eq!(FileLayoutHint4::decode_body(&hint.encode_body().unwrap()).unwrap(), hint);
        // Bytes left over are an error.
        let mut extra = hint.encode_body().unwrap();
        extra.extend_from_slice(&[0; 4]);
        assert!(FileLayoutHint4::decode_body(&extra).is_err());
    }

    #[test]
    fn validate_catches_empty_multipath_and_duplicate_dense_fh() {
        let layout_ok = FileLayout4 { deviceid: [0; 16], util: 4096 | NFL4_UFLG_DENSE | NFL42_UFLG_IO_ADVISE_THRU_MDS, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![vec![1], vec![2], vec![3], vec![4]] };
        assert!(layout_ok.io_advise_through_mds());
        assert_eq!(layout_ok.validate(&rfc_device()), Ok(()));

        // Duplicate FH on DS 0 (stripe indices 1 and 3 both target DS 0) violates RFC 8881 sec. 13.3.
        let dup_fh = FileLayout4 { fh_list: vec![vec![1], vec![0xAA], vec![3], vec![0xAA]], ..layout_ok.clone() };
        assert_eq!(dup_fh.validate(&rfc_device()), Err(FileLayoutError::DuplicateDenseFh));

        // Empty multipath list is rejected by both validate() and locate().
        let empty_mp = FileLayoutDsAddr4 { stripe_indices: vec![0], multipath_ds_list: vec![vec![]] };
        let simple = FileLayout4 { deviceid: [0; 16], util: 4096, first_stripe_index: 0, pattern_offset: 0, fh_list: vec![] };
        assert_eq!(simple.validate(&empty_mp), Err(FileLayoutError::EmptyMultipathList));
        assert_eq!(simple.locate(&empty_mp, 0), Err(FileLayoutError::EmptyMultipathList));

        // Hint helpers.
        let hint = FileLayoutHint4 { care: NFLH4_CARE_DENSE | NFL42_CARE_IO_ADVISE_THRU_MDS, util: NFL4_MIN_STRIPE_UNIT_SIZE | NFL4_UFLG_DENSE | NFL42_UFLG_IO_ADVISE_THRU_MDS, stripe_count: 2 };
        assert_eq!(hint.stripe_unit(), 64);
        assert!(hint.is_dense() && hint.io_advise_through_mds() && hint.cares(NFLH4_CARE_DENSE) && !hint.cares(NFLH4_CARE_STRIPE_COUNT));
    }
}
