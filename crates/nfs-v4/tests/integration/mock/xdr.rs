//! The mock server's view of the wire: requests read through the RFC XDR,
//! replies written by hand and then checked against it.
//!
//! A request is decoded strictly by the oracle and flattened to
//! `field path -> value`, so the server reads `argarray[2].opopen.seqid` by
//! its RFC name and a request that is not valid XDR for its type never
//! reaches the server's logic. A reply is written with [`W`], and before it
//! is sent the oracle decodes it as the RFC's reply type: a mock that
//! answers with something the protocol does not allow fails the test rather
//! than teaching the client a wrong lesson.

use std::collections::BTreeMap;

use crate::oracle::{Leaf, spec};

/// A decoded value, flattened to `path -> scalar`.
#[derive(Debug, Clone)]
pub struct Args(BTreeMap<String, Leaf>);

impl Args {
    /// Decode `bytes` strictly as the RFC type `type_name`.
    pub fn decode(type_name: &str, bytes: &[u8]) -> Result<Self, String> {
        let value = spec().decode(type_name, bytes)?;
        let mut leaves = BTreeMap::new();
        value.flatten("", &mut leaves);
        Ok(Self(leaves))
    }

    fn leaf(&self, path: &str) -> &Leaf {
        self.0.get(path).unwrap_or_else(|| {
            // Name what is there instead, to make a mistyped path a quick fix.
            let parent = path.rsplit_once('.').map_or("", |(p, _)| p);
            let near: Vec<&String> = self.0.keys().filter(|k| k.starts_with(parent)).take(40).collect();
            panic!("no field `{path}`; fields under `{parent}`: {near:?}")
        })
    }

    pub fn u64(&self, path: &str) -> u64 {
        match self.leaf(path) {
            Leaf::Num(v) => *v,
            Leaf::Bytes(_) => panic!("`{path}` is bytes, not a number"),
        }
    }

    pub fn u32(&self, path: &str) -> u32 {
        u32::try_from(self.u64(path)).unwrap_or_else(|_| panic!("`{path}` does not fit 32 bits"))
    }

    pub fn bool(&self, path: &str) -> bool {
        self.u64(path) != 0
    }

    pub fn bytes(&self, path: &str) -> Vec<u8> {
        match self.leaf(path) {
            Leaf::Bytes(b) => b.clone(),
            Leaf::Num(_) => panic!("`{path}` is a number, not bytes"),
        }
    }

    /// The text at `path`: an address, never a file name or a link target,
    /// which are bytes and are read with [`bytes`](Self::bytes).
    pub fn string(&self, path: &str) -> String {
        String::from_utf8(self.bytes(path)).unwrap_or_else(|_| panic!("`{path}` is not UTF-8"))
    }

    /// The fixed-length opaque at `path`.
    pub fn fixed<const N: usize>(&self, path: &str) -> [u8; N] {
        let bytes = self.bytes(path);
        assert_eq!(bytes.len(), N, "`{path}` is {} bytes, not {N}", bytes.len());
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    /// How many elements the counted array at `path` has.
    pub fn count(&self, path: &str) -> usize {
        self.u64(&format!("{path}.#")) as usize
    }

    /// The words of the bitmap at `path`.
    pub fn bitmap(&self, path: &str) -> Vec<u32> {
        (0..self.count(path)).map(|i| self.u32(&format!("{path}[{i}]"))).collect()
    }

    /// The stateid at `path`: `(seqid, other)`.
    pub fn stateid(&self, path: &str) -> (u32, [u8; 12]) {
        (self.u32(&format!("{path}.seqid")), self.fixed(&format!("{path}.other")))
    }

    /// The operation at `index` of a COMPOUND's or CB_COMPOUND's argument or
    /// result array named `array`.
    pub fn op(&self, array: &str, disc: &str, index: usize) -> Op<'_> {
        let base = format!("{array}[{index}]");
        let opnum = self.u32(&format!("{base}.{disc}"));
        // The union arm is the one field of the element other than the
        // discriminant; operations with void arguments have none.
        let prefix = format!("{base}.");
        let arm = self.0.keys().filter_map(|k| k.strip_prefix(&prefix)).map(|rest| rest.split(['.', '[']).next().unwrap_or(rest)).find(|name| *name != disc).map(|name| format!("{base}.{name}"));
        Op { args: self, arm, opnum }
    }
}

/// One operation's arguments, read by field name.
#[derive(Debug, Clone)]
pub struct Op<'a> {
    args: &'a Args,
    arm: Option<String>,
    pub opnum: u32,
}

impl Op<'_> {
    fn path(&self, field: &str) -> String {
        let arm = self.arm.as_deref().unwrap_or_else(|| panic!("operation {} has no arguments, wanted `{field}`", self.opnum));
        format!("{arm}.{field}")
    }

    pub fn u32(&self, field: &str) -> u32 {
        self.args.u32(&self.path(field))
    }

    pub fn u64(&self, field: &str) -> u64 {
        self.args.u64(&self.path(field))
    }

    pub fn bool(&self, field: &str) -> bool {
        self.args.bool(&self.path(field))
    }

    pub fn bytes(&self, field: &str) -> Vec<u8> {
        self.args.bytes(&self.path(field))
    }

    pub fn string(&self, field: &str) -> String {
        self.args.string(&self.path(field))
    }

    pub fn fixed<const N: usize>(&self, field: &str) -> [u8; N] {
        self.args.fixed(&self.path(field))
    }

    pub fn count(&self, field: &str) -> usize {
        self.args.count(&self.path(field))
    }

    pub fn bitmap(&self, field: &str) -> Vec<u32> {
        self.args.bitmap(&self.path(field))
    }

    pub fn stateid(&self, field: &str) -> (u32, [u8; 12]) {
        self.args.stateid(&self.path(field))
    }
}

/// Writes XDR.
#[derive(Debug, Default, Clone)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn i64(self, v: i64) -> Self {
        self.u64(v as u64)
    }

    pub fn bool(self, v: bool) -> Self {
        self.u32(u32::from(v))
    }

    /// Bytes as they are: a fixed-length opaque, or XDR already encoded.
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    /// A variable-length opaque or string.
    pub fn opaque(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        self.raw(bytes)
    }

    pub fn str(self, s: &str) -> Self {
        self.opaque(s.as_bytes())
    }

    pub fn bitmap(mut self, words: &[u32]) -> Self {
        self = self.u32(words.len() as u32);
        for w in words {
            self = self.u32(*w);
        }
        self
    }

    pub fn stateid(self, seqid: u32, other: &[u8; 12]) -> Self {
        self.u32(seqid).raw(other)
    }

    /// `nfstime4`.
    pub fn time(self, seconds: i64, nseconds: u32) -> Self {
        self.i64(seconds).u32(nseconds)
    }

    pub fn done(self) -> Vec<u8> {
        self.0
    }
}

/// A bitmap with these bits set.
pub fn bits(numbers: &[u32]) -> Vec<u32> {
    let mut words = Vec::new();
    for &n in numbers {
        let word = (n / 32) as usize;
        if words.len() <= word {
            words.resize(word + 1, 0);
        }
        words[word] |= 1 << (n % 32);
    }
    words
}

/// The bits set in a bitmap, ascending.
pub fn bit_numbers(words: &[u32]) -> Vec<u32> {
    words.iter().enumerate().flat_map(|(i, w)| (0..32).filter(move |b| w & (1 << b) != 0).map(move |b| i as u32 * 32 + b)).collect()
}

/// Reads XDR that the oracle has no type for: attribute values, which the
/// protocol carries as an opaque whose layout the bitmap decides.
#[derive(Debug)]
pub struct R<'a>(pub &'a [u8]);

impl R<'_> {
    pub fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some((u64::from(self.u32()?) << 32) | u64::from(self.u32()?))
    }

    pub fn opaque(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        let padded = len.next_multiple_of(4);
        if self.0.len() < padded {
            return None;
        }
        let (body, rest) = self.0.split_at(padded);
        self.0 = rest;
        Some(body[..len].to_vec())
    }
}
