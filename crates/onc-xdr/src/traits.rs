use std::io::{Read, Write};

use super::Result;

/// Packing trait
pub trait Pack {
    /// Returns the packed size of the type.
    ///
    /// This should include any padding that is required to align the data.
    /// This is used to determine how much space to allocate when packing the type.
    fn packed_size(&self) -> usize;

    /// Packs the type into a byte slice.
    ///
    /// # Errors
    ///
    /// Returns `Error::Io` when writing to `out` fails, and `Error::ObjectTooLarge` when a length
    /// does not fit the 32-bit XDR length field.
    fn pack(&self, out: &mut impl Write) -> Result<usize>;
}

/// Unpacking trait
pub trait Unpack: Sized {
    /// Unpacks the type from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns `Error::Io` when `input` fails or ends before the value does, and
    /// `Error::InvalidEnumValue` when an enum or bool carries a discriminant the type does not
    /// define.
    fn unpack(input: &mut impl Read) -> Result<(Self, usize)>;
}
