//! Encoding and decoding helpers shared by the NFSv4 wire types.
//!
//! Every type in this crate implements [`Pack`] and [`Unpack`] by hand, and
//! two things go wrong when that is done with bare `n += x.pack(out)?` lines:
//! the running byte count drifts from what was written, and `packed_size()`
//! drifts from `pack()`. The RPC layer checks the second and refuses to send a
//! call whose size was mis-stated, so either slip turns a valid request into
//! an error far from its cause.
//!
//! [`Enc`] and [`Dec`] keep the count themselves, and [`packed_size_of`]
//! measures a value by packing it into a sink that only counts, so there is
//! one description of each wire format instead of two that must agree.

use std::io::{Read, Write};

use onc_xdr::{Pack, Unpack};

use crate::wire::Stateid4;

/// A sink that counts the bytes written to it and keeps none of them.
pub(crate) struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.0 += buf.len();
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The exact number of bytes `pack` writes for `value`.
///
/// Runs `pack` against a counting sink. A payload is counted, not copied, so
/// this costs one more walk over the value's fields and nothing per data byte.
/// A value that cannot be packed (a length over 32 bits) reports the bytes
/// written before the failure; the real `pack` then fails the same way.
pub(crate) fn packed_size_of<F>(pack: F) -> usize
where
    F: FnOnce(&mut Counter) -> onc_xdr::Result<usize>,
{
    let mut counter = Counter(0);
    let _unused = pack(&mut counter);
    counter.0
}

/// Sizes a [`Pack`] value by packing it into the counting sink.
macro_rules! counted_size {
    () => {
        fn packed_size(&self) -> usize {
            $crate::xdr::packed_size_of(|out| self.pack(out))
        }
    };
}
pub(crate) use counted_size;

/// An XDR encoder that tracks how many bytes it has written.
///
/// Errors are sticky: after the first failure every later call is a no-op and
/// [`finish`](Self::finish) returns that failure, so a sequence of fields
/// reads as a chain rather than a column of `?`.
pub(crate) struct Enc<'a, W: Write> {
    out: &'a mut W,
    written: usize,
    err: Option<onc_xdr::Error>,
}

impl<'a, W: Write> Enc<'a, W> {
    pub(crate) const fn new(out: &'a mut W) -> Self {
        Self { out, written: 0, err: None }
    }

    /// The byte count, or the first error.
    pub(crate) fn finish(self) -> onc_xdr::Result<usize> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.written),
        }
    }

    /// Record an encoding error if none has occurred yet.
    pub(crate) fn fail(&mut self, err: onc_xdr::Error) {
        if self.err.is_none() {
            self.err = Some(err);
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        if self.err.is_none() {
            match self.out.write_all(bytes) {
                Ok(()) => self.written += bytes.len(),
                Err(e) => self.err = Some(onc_xdr::Error::Io(e)),
            }
        }
    }

    fn pad_for(&mut self, len: usize) {
        const ZERO: [u8; 3] = [0; 3];
        let pad = (4 - len % 4) % 4;
        self.raw(ZERO.get(..pad).unwrap_or(&[]));
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.raw(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.raw(&v.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.raw(&v.to_be_bytes());
    }

    /// An XDR `bool`: 1 or 0 in four bytes (RFC 4506 sec. 4.4).
    pub(crate) fn bool(&mut self, v: bool) {
        self.u32(u32::from(v));
    }

    /// A length that must fit XDR's 32-bit count.
    pub(crate) fn len(&mut self, len: usize) {
        match u32::try_from(len) {
            Ok(v) => self.u32(v),
            Err(_) => {
                if self.err.is_none() {
                    self.err = Some(onc_xdr::Error::ObjectTooLarge(len));
                }
            },
        }
    }

    /// Fixed-length opaque: the bytes and their padding, no length
    /// (RFC 4506 sec. 4.9).
    pub(crate) fn fixed(&mut self, bytes: &[u8]) {
        self.raw(bytes);
        self.pad_for(bytes.len());
    }

    /// Variable-length opaque: length, bytes, padding (RFC 4506 sec. 4.10).
    pub(crate) fn opaque(&mut self, bytes: &[u8]) {
        self.len(bytes.len());
        self.fixed(bytes);
    }

    /// A string: the same wire form as variable-length opaque
    /// (RFC 4506 sec. 4.11).
    ///
    /// For the strings that are text: tags, owners, network addresses. A
    /// file name or a link target is not one of them and goes out through
    /// [`opaque`](Self::opaque), byte for byte (see [`Dec::string`]).
    pub(crate) fn string(&mut self, s: &str) {
        self.opaque(s.as_bytes());
    }

    /// A `bitmap4`: a counted array of 32-bit words (RFC 7530 sec. 2.2).
    pub(crate) fn bitmap(&mut self, words: &[u32]) {
        self.len(words.len());
        for &w in words {
            self.u32(w);
        }
    }

    pub(crate) fn stateid(&mut self, sid: &Stateid4) {
        self.u32(sid.seqid);
        self.raw(&sid.other);
    }

    /// Any other [`Pack`] value.
    pub(crate) fn put(&mut self, v: &impl Pack) {
        if self.err.is_none() {
            match v.pack(self.out) {
                Ok(n) => self.written += n,
                Err(e) => self.err = Some(e),
            }
        }
    }

    /// A counted array: the element count, then each element through `each`.
    pub(crate) fn list<T>(&mut self, items: &[T], mut each: impl FnMut(&mut Self, &T)) {
        self.len(items.len());
        for item in items {
            each(self, item);
        }
    }

    /// Optional data (`T *x`): a present flag, then the value if present
    /// (RFC 4506 sec. 4.19).
    pub(crate) fn option<T>(&mut self, item: Option<&T>, each: impl FnOnce(&mut Self, &T)) {
        match item {
            Some(v) => {
                self.bool(true);
                each(self, v);
            },
            None => self.bool(false),
        }
    }

    /// A counted array bounded at one element (`T x<1>`): the count, 0 or
    /// 1, then the element if there is one. The same bytes as optional data,
    /// which is why the RFCs use it for an optional field.
    pub(crate) fn at_most_one<T>(&mut self, item: Option<&T>, each: impl FnOnce(&mut Self, &T)) {
        self.option(item, each);
    }
}

/// An XDR decoder that tracks how many bytes it has read.
pub(crate) struct Dec<'a, R: Read> {
    input: &'a mut R,
    read: usize,
}

impl<'a, R: Read> Dec<'a, R> {
    pub(crate) const fn new(input: &'a mut R) -> Self {
        Self { input, read: 0 }
    }

    /// Bytes consumed so far.
    pub(crate) const fn consumed(&self) -> usize {
        self.read
    }

    pub(crate) fn u32(&mut self) -> onc_xdr::Result<u32> {
        let mut b = [0u8; 4];
        self.input.read_exact(&mut b).map_err(onc_xdr::Error::Io)?;
        self.read += 4;
        Ok(u32::from_be_bytes(b))
    }

    pub(crate) fn u64(&mut self) -> onc_xdr::Result<u64> {
        let mut b = [0u8; 8];
        self.input.read_exact(&mut b).map_err(onc_xdr::Error::Io)?;
        self.read += 8;
        Ok(u64::from_be_bytes(b))
    }

    pub(crate) fn i64(&mut self) -> onc_xdr::Result<i64> {
        let mut b = [0u8; 8];
        self.input.read_exact(&mut b).map_err(onc_xdr::Error::Io)?;
        self.read += 8;
        Ok(i64::from_be_bytes(b))
    }

    /// An XDR `bool`. Any non-zero value reads as true: a peer that sends 2
    /// has still said "yes", and the decoders here face servers that may be
    /// sloppy or hostile, so the value is taken rather than refused.
    pub(crate) fn bool(&mut self) -> onc_xdr::Result<bool> {
        Ok(self.u32()? != 0)
    }

    /// Fixed-length opaque of `N` bytes plus its padding.
    pub(crate) fn fixed<const N: usize>(&mut self) -> onc_xdr::Result<[u8; N]> {
        let mut b = [0u8; N];
        self.input.read_exact(&mut b).map_err(onc_xdr::Error::Io)?;
        self.read += N;
        self.skip_pad(N)?;
        Ok(b)
    }

    fn skip_pad(&mut self, len: usize) -> onc_xdr::Result<()> {
        let pad = (4 - len % 4) % 4;
        onc_xdr::skip_pad(self.input, pad)?;
        self.read += pad;
        Ok(())
    }

    /// Variable-length opaque. The declared length is the peer's, so the
    /// buffer grows only as bytes arrive (see [`onc_xdr::PREALLOC_CAP`]).
    pub(crate) fn opaque(&mut self) -> onc_xdr::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        let data = onc_xdr::read_bytes(self.input, len)?;
        self.read += len;
        self.skip_pad(len)?;
        Ok(data)
    }

    /// A string of text: a tag, an owner, a network address. Invalid UTF-8
    /// is replaced, not refused: a server may put any bytes in one, and that
    /// is something to report, not a reason to drop the reply.
    ///
    /// Not for file names or link targets, which are read with
    /// [`opaque`](Self::opaque) and kept as bytes. `component4` is an
    /// `opaque<>` under its typedefs and `linktext4` is one outright
    /// (RFC 7530 sec. 2.1); servers that store names as uninterpreted bytes
    /// are common (sec. 12.3) and compare them octet by octet (sec. 12.8),
    /// and a link's contents are opaque to the protocol (sec. 12.4). A
    /// replaced byte would make such a name one the server does not have.
    pub(crate) fn string(&mut self) -> onc_xdr::Result<String> {
        let bytes = self.opaque()?;
        Ok(match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })
    }

    /// A `bitmap4`.
    pub(crate) fn bitmap(&mut self) -> onc_xdr::Result<Vec<u32>> {
        self.list(Self::u32)
    }

    pub(crate) fn stateid(&mut self) -> onc_xdr::Result<Stateid4> {
        let seqid = self.u32()?;
        let other = self.fixed::<12>()?;
        Ok(Stateid4 { seqid, other })
    }

    /// Any other [`Unpack`] value.
    pub(crate) fn get<T: Unpack>(&mut self) -> onc_xdr::Result<T> {
        let (v, n) = T::unpack(self.input)?;
        self.read += n;
        Ok(v)
    }

    /// A counted array. The count is the peer's, so the vector's capacity is
    /// bounded up front and grows with what actually decodes.
    pub(crate) fn list<T>(&mut self, mut each: impl FnMut(&mut Self) -> onc_xdr::Result<T>) -> onc_xdr::Result<Vec<T>> {
        let count = self.u32()? as usize;
        let mut items = onc_xdr::vec_with_capacity(count);
        for _ in 0..count {
            items.push(each(self)?);
        }
        Ok(items)
    }

    /// Optional data (`T *x`).
    pub(crate) fn option<T>(&mut self, each: impl FnOnce(&mut Self) -> onc_xdr::Result<T>) -> onc_xdr::Result<Option<T>> {
        if self.bool()? { each(self).map(Some) } else { Ok(None) }
    }

    /// A counted array bounded at one element (`T x<1>`): count 0 or 1,
    /// followed by the element when count is 1. Rejects counts above 1.
    pub(crate) fn at_most_one<T>(&mut self, each: impl FnOnce(&mut Self) -> onc_xdr::Result<T>) -> onc_xdr::Result<Option<T>> {
        match self.u32()? {
            0 => Ok(None),
            1 => each(self).map(Some),
            other => Err(onc_xdr::Error::ObjectTooLarge(other as usize)),
        }
    }
}

/// Decode a value from a byte slice that must hold exactly that value.
///
/// For the bodies NFSv4 nests inside an opaque -- a layout, a device address,
/// a notification -- where bytes left over mean the body was not what the
/// decoder took it for.
pub(crate) fn decode_exact<T>(bytes: &[u8], decode: impl FnOnce(&mut Dec<'_, &[u8]>) -> onc_xdr::Result<T>) -> onc_xdr::Result<T> {
    let mut input = bytes;
    let mut dec = Dec::new(&mut input);
    let value = decode(&mut dec)?;
    if dec.consumed() == bytes.len() { Ok(value) } else { Err(bytes_left_over()) }
}

/// Decode a value from the front of a byte slice, and return it with the
/// bytes after it.
///
/// For the few bodies a real server is known to send with something other
/// than exactly the value in them; the caller decides what may follow.
pub(crate) fn decode_prefix<T>(bytes: &[u8], decode: impl FnOnce(&mut Dec<'_, &[u8]>) -> onc_xdr::Result<T>) -> onc_xdr::Result<(T, &[u8])> {
    let mut input = bytes;
    let mut dec = Dec::new(&mut input);
    let value = decode(&mut dec)?;
    let consumed = dec.consumed();
    Ok((value, bytes.get(consumed..).unwrap_or_default()))
}

/// The error for a body that holds more than the value it should.
pub(crate) fn bytes_left_over() -> onc_xdr::Error {
    onc_xdr::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, "bytes left over after the value"))
}

/// Encode a value into a fresh buffer.
pub(crate) fn encode_to_vec(encode: impl FnOnce(&mut Enc<'_, Vec<u8>>)) -> onc_xdr::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut enc = Enc::new(&mut buf);
    encode(&mut enc);
    let _written = enc.finish()?;
    Ok(buf)
}

/// A type that writes its own XDR through an [`Enc`].
pub(crate) trait XdrEncode {
    fn encode<W: Write>(&self, e: &mut Enc<'_, W>);
}

/// A type that reads its own XDR through a [`Dec`].
pub(crate) trait XdrDecode: Sized {
    fn decode<R: Read>(d: &mut Dec<'_, R>) -> onc_xdr::Result<Self>;
}

impl<W: Write> Enc<'_, W> {
    /// A value that implements [`XdrEncode`].
    pub(crate) fn enc(&mut self, v: &impl XdrEncode) {
        v.encode(self);
    }

    /// A counted array of [`XdrEncode`] values.
    pub(crate) fn enc_list<T: XdrEncode>(&mut self, items: &[T]) {
        self.list(items, |e, item| item.encode(e));
    }
}

impl<R: Read> Dec<'_, R> {
    /// A value that implements [`XdrDecode`].
    pub(crate) fn dec<T: XdrDecode>(&mut self) -> onc_xdr::Result<T> {
        T::decode(self)
    }

    /// A counted array of [`XdrDecode`] values.
    pub(crate) fn dec_list<T: XdrDecode>(&mut self) -> onc_xdr::Result<Vec<T>> {
        self.list(T::decode)
    }
}

/// The public [`Pack`] for a type that implements [`XdrEncode`].
macro_rules! impl_pack {
    ($($t:ty),+ $(,)?) => {$(
        impl onc_xdr::Pack for $t {
            $crate::xdr::counted_size!();

            fn pack(&self, out: &mut impl std::io::Write) -> onc_xdr::Result<usize> {
                let mut e = $crate::xdr::Enc::new(out);
                $crate::xdr::XdrEncode::encode(self, &mut e);
                e.finish()
            }
        }
    )+};
}
pub(crate) use impl_pack;

/// The public [`Unpack`] for a type that implements [`XdrDecode`].
macro_rules! impl_unpack {
    ($($t:ty),+ $(,)?) => {$(
        impl onc_xdr::Unpack for $t {
            fn unpack(input: &mut impl std::io::Read) -> onc_xdr::Result<(Self, usize)> {
                let mut d = $crate::xdr::Dec::new(input);
                let v = <Self as $crate::xdr::XdrDecode>::decode(&mut d)?;
                Ok((v, d.consumed()))
            }
        }
    )+};
}
pub(crate) use impl_unpack;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_counts_what_it_writes() {
        let mut buf = Vec::new();
        let mut e = Enc::new(&mut buf);
        e.u32(7);
        e.u64(9);
        e.bool(true);
        e.opaque(b"abcde");
        e.string("xy");
        e.bitmap(&[1, 2]);
        e.fixed(&[1, 2, 3]);
        let n = e.finish().unwrap();
        assert_eq!(n, buf.len());
        assert_eq!(n, 4 + 8 + 4 + (4 + 8) + (4 + 4) + (4 + 8) + 4);
        assert_eq!(n % 4, 0);
    }

    #[test]
    fn dec_reads_back_what_enc_wrote() {
        let buf = encode_to_vec(|e| {
            e.u32(7);
            e.i64(-9);
            e.bool(true);
            e.opaque(b"abcde");
            e.string("xy");
            e.bitmap(&[1, 2]);
            e.fixed(&[1, 2, 3]);
            e.stateid(&Stateid4 { seqid: 5, other: [9; 12] });
            e.list(&[10u32, 20], |e, v| {
                e.u32(*v);
            });
            e.option(Some(&3u64), |e, v| {
                e.u64(*v);
            });
            e.option(None::<&u64>, |e, v| {
                e.u64(*v);
            });
        })
        .unwrap();
        let got = decode_exact(&buf, |d| {
            assert_eq!(d.u32()?, 7);
            assert_eq!(d.i64()?, -9);
            assert!(d.bool()?);
            assert_eq!(d.opaque()?, b"abcde");
            assert_eq!(d.string()?, "xy");
            assert_eq!(d.bitmap()?, [1, 2]);
            assert_eq!(d.fixed::<3>()?, [1, 2, 3]);
            assert_eq!(d.stateid()?, Stateid4 { seqid: 5, other: [9; 12] });
            assert_eq!(d.list(Dec::u32)?, [10, 20]);
            assert_eq!(d.option(Dec::u64)?, Some(3));
            assert_eq!(d.option(Dec::u64)?, None);
            Ok(d.consumed())
        })
        .unwrap();
        assert_eq!(got, buf.len());
    }

    #[test]
    fn decode_exact_refuses_leftover_bytes() {
        assert!(decode_exact(&[0, 0, 0, 1, 0, 0, 0, 2], |d| d.u32().map(drop)).is_err());
        assert!(decode_exact(&[0, 0, 0, 1], |d| d.u32().map(drop)).is_ok());
    }

    #[test]
    fn a_forged_length_does_not_reserve_memory() {
        // Declares 4 GiB, supplies 3 bytes.
        let bytes = [0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3];
        let mut input = &bytes[..];
        assert!(Dec::new(&mut input).opaque().is_err());
        let mut input = &bytes[..];
        assert!(Dec::new(&mut input).list(Dec::u64).is_err());
    }

    #[test]
    fn counted_size_matches_pack() {
        struct Sample(Vec<u8>);
        impl Pack for Sample {
            counted_size!();

            fn pack(&self, out: &mut impl Write) -> onc_xdr::Result<usize> {
                let mut e = Enc::new(out);
                e.u32(1);
                e.opaque(&self.0);
                e.finish()
            }
        }
        for len in 0..9 {
            let s = Sample(vec![0xAB; len]);
            let mut buf = Vec::new();
            assert_eq!(s.pack(&mut buf).unwrap(), s.packed_size());
            assert_eq!(buf.len(), s.packed_size());
        }
    }
}
