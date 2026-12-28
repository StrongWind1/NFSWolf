//! The secret state verifier (SSV) of NFSv4.1 state protection
//! ([RFC 8881] sec. 2.10.9, 18.35, 18.47).
//!
//! A client that asks `EXCHANGE_ID` for `SP4_SSV` protection shares a
//! secret with the server, the SSV, which starts as zeros and is changed by
//! `SET_SSV`. Both sides derive four subkeys from it. This module keeps the
//! client's copy and computes what the protocol asks of it:
//!
//! - the digest `SET_SSV` carries to prove the client knows the current
//!   SSV, and the check of the digest the server answers with
//!   ([`Ssv::request_digest`], [`Ssv::reply_digest`], and
//!   [`Nfs4Client::update_ssv`](crate::Nfs4Client::update_ssv), which does
//!   both);
//! - the two tokens of the SSV GSS mechanism: the message integrity token
//!   ([`Ssv::mic`], [`Ssv::verify_mic`]) and the sealed, encrypted one
//!   ([`Ssv::seal`], [`Ssv::unseal`]).
//!
//! The tokens are the mechanism's whole output. Carrying them in RPCSEC_GSS
//! credentials and message bodies is the RPC layer's business, and is not
//! done here.
//!
//! [RFC 8881]: https://www.rfc-editor.org/rfc/rfc8881

use std::collections::VecDeque;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use crate::ops::ArgOp;
use crate::res::ResOpData;
use crate::wire_v41::{SsvProtInfo4, SsvSpParms4, StateProtectOps4};
use crate::xdr::{decode_exact, encode_to_vec};

/// DER value octets of the SSV GSS mechanism OID
/// (`1.3.6.1.4.1.28882.1.1`, RFC 8881 sec. 2.10.9).
pub const SSV_MECH_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xe1, 0x52, 0x01, 0x01];

/// The arc 2.16.840.1.101.3.4 (NIST algorithms) in DER, which the hash and
/// cipher OIDs below extend (RFC 4055 sec. 2.1, RFC 3565 sec. 4.1).
const NIST_ALGORITHMS: [u8; 7] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];

/// An object identifier as `sec_oid4` carries it, with the DER tag and
/// length taken off if they are there.
fn oid_value(oid: &[u8]) -> &[u8] {
    match oid {
        [0x06, len, value @ ..] if usize::from(*len) == value.len() => value,
        value => value,
    }
}

/// The two octets after the NIST algorithms arc, if `oid` is under it.
fn nist_algorithm(oid: &[u8]) -> Option<(u8, u8)> {
    match oid_value(oid).strip_prefix(&NIST_ALGORITHMS)? {
        [family, member] => Some((*family, *member)),
        _ => None,
    }
}

/// A one-way hash the SSV can be used with (RFC 8881 sec. 18.35.3).
///
/// `id-sha1` is also defined for the purpose; it is left out here, and a
/// client simply does not offer it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsvHash {
    /// `id-sha224`.
    Sha224,
    /// `id-sha256`.
    Sha256,
    /// `id-sha384`.
    Sha384,
    /// `id-sha512`.
    Sha512,
}

impl SsvHash {
    /// The algorithm's OID, 2.16.840.1.101.3.4.2.n (RFC 4055 sec. 2.1), as
    /// the DER value octets `ssp_hash_algs` holds.
    #[must_use]
    pub const fn oid(self) -> [u8; 9] {
        let member = match self {
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
            Self::Sha224 => 4,
        };
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, member]
    }

    /// The hash an OID names, with or without its DER tag and length.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        match nist_algorithm(oid)? {
            (2, 1) => Some(Self::Sha256),
            (2, 2) => Some(Self::Sha384),
            (2, 3) => Some(Self::Sha512),
            (2, 4) => Some(Self::Sha224),
            _ => None,
        }
    }

    /// Bytes of output.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Bytes per block of the compression function, which HMAC pads its key
    /// to (RFC 2104 sec. 2).
    const fn block_len(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }

    /// The hash of `parts`, one after another.
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hasher = D::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
        match self {
            Self::Sha224 => run::<Sha224>(parts),
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha384 => run::<Sha384>(parts),
            Self::Sha512 => run::<Sha512>(parts),
        }
    }

    /// HMAC of `text` under `key` (RFC 2104 sec. 2).
    #[must_use]
    pub fn hmac(self, key: &[u8], text: &[u8]) -> Vec<u8> {
        // A key longer than a block is hashed first; either way it is then
        // padded with zeros to a block.
        let mut block = if key.len() > self.block_len() { self.digest(&[key]) } else { key.to_vec() };
        block.resize(self.block_len(), 0);
        let inner_pad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
        let outer_pad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
        let inner = self.digest(&[&inner_pad, text]);
        self.digest(&[&outer_pad, &inner])
    }
}

/// A cipher the SSV mechanism's sealed tokens can use: AES in CBC mode, by
/// key size (RFC 8881 sec. 18.35.3). Its key length is also what all four
/// subkeys are cut to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsvCipher {
    /// `id-aes128-CBC`.
    Aes128,
    /// `id-aes192-CBC`.
    Aes192,
    /// `id-aes256-CBC`, which every server must support.
    Aes256,
}

impl SsvCipher {
    /// The algorithm's OID, 2.16.840.1.101.3.4.1.n (RFC 3565 sec. 4.1), as
    /// the DER value octets `ssp_encr_algs` holds.
    #[must_use]
    pub const fn oid(self) -> [u8; 9] {
        let member = match self {
            Self::Aes128 => 2,
            Self::Aes192 => 22,
            Self::Aes256 => 42,
        };
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, member]
    }

    /// The cipher an OID names, with or without its DER tag and length.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        match nist_algorithm(oid)? {
            (1, 2) => Some(Self::Aes128),
            (1, 22) => Some(Self::Aes192),
            (1, 42) => Some(Self::Aes256),
            _ => None,
        }
    }

    /// Bytes of key.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }

    /// The block cipher under `key`. `None` when `key` is not this
    /// cipher's length.
    fn keyed(self, key: &[u8]) -> Option<Keyed> {
        Some(match self {
            Self::Aes128 => Keyed::Aes128(Aes128::new_from_slice(key).ok()?),
            Self::Aes192 => Keyed::Aes192(Aes192::new_from_slice(key).ok()?),
            Self::Aes256 => Keyed::Aes256(Aes256::new_from_slice(key).ok()?),
        })
    }

    /// `data` encrypted in CBC mode (NIST SP 800-38A sec. 6.2). `None` when
    /// `key` is not this cipher's length or `data` is not whole blocks.
    fn cbc_encrypt(self, key: &[u8], iv: [u8; BLOCK_LEN], data: &[u8]) -> Option<Vec<u8>> {
        let cipher = self.keyed(key)?;
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        if !rest.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(data.len());
        let mut previous = iv;
        for block in blocks {
            // Each block is mixed with the ciphertext before it, the first
            // with the IV, and then encrypted.
            let mut mixed = [0u8; BLOCK_LEN];
            for (m, (plain, before)) in mixed.iter_mut().zip(block.iter().zip(previous)) {
                *m = plain ^ before;
            }
            previous = cipher.encrypt(mixed);
            out.extend_from_slice(&previous);
        }
        Some(out)
    }

    /// The inverse of [`cbc_encrypt`](Self::cbc_encrypt), under the same
    /// conditions.
    fn cbc_decrypt(self, key: &[u8], iv: [u8; BLOCK_LEN], data: &[u8]) -> Option<Vec<u8>> {
        let cipher = self.keyed(key)?;
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        if !rest.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(data.len());
        let mut previous = iv;
        for block in blocks {
            let mixed = cipher.decrypt(*block);
            out.extend(mixed.iter().zip(previous).map(|(m, before)| m ^ before));
            previous = *block;
        }
        Some(out)
    }
}

/// The block length of AES, whatever its key: the unit sealed tokens are
/// padded to, and the length of their initialization vector.
pub const BLOCK_LEN: usize = 16;

/// AES with its key schedule done.
enum Keyed {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl Keyed {
    fn encrypt(&self, block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut buf = block.into();
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(&mut buf),
            Self::Aes192(cipher) => cipher.encrypt_block(&mut buf),
            Self::Aes256(cipher) => cipher.encrypt_block(&mut buf),
        }
        buf.into()
    }

    fn decrypt(&self, block: [u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut buf = block.into();
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(&mut buf),
            Self::Aes192(cipher) => cipher.decrypt_block(&mut buf),
            Self::Aes256(cipher) => cipher.decrypt_block(&mut buf),
        }
        buf.into()
    }
}

/// Which of the four keys derived from the SSV (`ssv_subkey4`, RFC 8881
/// sec. 2.10.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsvSubkey {
    /// `SSV4_SUBKEY_MIC_I2T`: integrity of what the client sends.
    MicFromClient,
    /// `SSV4_SUBKEY_MIC_T2I`: integrity of what the server sends.
    MicFromServer,
    /// `SSV4_SUBKEY_SEAL_I2T`: encryption of what the client sends.
    SealFromClient,
    /// `SSV4_SUBKEY_SEAL_T2I`: encryption of what the server sends.
    SealFromServer,
}

impl SsvSubkey {
    /// The value of the `ssv_subkey4` enumeration.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::MicFromClient => 1,
            Self::MicFromServer => 2,
            Self::SealFromClient => 3,
            Self::SealFromServer => 4,
        }
    }
}

/// Whether two byte strings are equal, taking the same time whatever they
/// hold: a digest compared any other way tells an attacker how much of a
/// guess was right.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// A client's copy of the SSV, and the algorithms it is used with.
///
/// Retains up to `window` concurrent versions of the SSV (`spi_window`,
/// RFC 8881 sec. 2.10.9 & 18.35.3) so tokens produced under a recent prior
/// version remain verifiable while a `SET_SSV` is in flight.
#[derive(Clone, PartialEq, Eq)]
pub struct Ssv {
    hash: SsvHash,
    cipher: SsvCipher,
    value: Vec<u8>,
    /// How many times `SET_SSV` has changed the SSV.
    sequence: u32,
    /// Number of concurrent SSV versions kept (`spi_window`, at least 1).
    window: u32,
    /// Previous `(sequence, value)` entries retained within `window`
    /// (oldest first, never including sequence 0).
    history: VecDeque<(u32, Vec<u8>)>,
    /// RPCSEC_GSS context handles granted by `EXCHANGE_ID` (`spi_handles`).
    handles: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Ssv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The value and history are secrets; say only what is not.
        f.debug_struct("Ssv").field("hash", &self.hash).field("cipher", &self.cipher).field("len", &self.value.len()).field("sequence", &self.sequence).field("window", &self.window).field("handles", &self.handles.len()).finish_non_exhaustive()
    }
}

impl Ssv {
    /// The SSV of a client ID just created: `ssv_len` zero bytes and a
    /// version window of 1 (RFC 8881 sec. 18.47.3).
    #[must_use]
    pub fn new(hash: SsvHash, cipher: SsvCipher, ssv_len: u32) -> Self {
        Self::with_window(hash, cipher, ssv_len, 1)
    }

    /// Like [`new`](Self::new), retaining up to `window.max(1)` concurrent
    /// SSV versions (`spi_window`, RFC 8881 sec. 18.35.3).
    #[must_use]
    pub fn with_window(hash: SsvHash, cipher: SsvCipher, ssv_len: u32, window: u32) -> Self {
        Self { hash, cipher, value: vec![0; ssv_len as usize], sequence: 0, window: window.max(1), history: VecDeque::new(), handles: Vec::new() }
    }

    /// Build `SP4_SSV` parameters offering SHA-256 / SHA-384 / SHA-512 and
    /// AES-256 / AES-192 / AES-128 (all compliant with RFC 8881 sec. 18.35.3
    /// Table 21).
    #[must_use]
    pub fn default_sp_parms(ops: StateProtectOps4, window: u32, num_gss_handles: u32) -> SsvSpParms4 {
        SsvSpParms4 { ops, hash_algs: vec![SsvHash::Sha256.oid().to_vec(), SsvHash::Sha384.oid().to_vec(), SsvHash::Sha512.oid().to_vec()], encr_algs: vec![SsvCipher::Aes256.oid().to_vec(), SsvCipher::Aes192.oid().to_vec(), SsvCipher::Aes128.oid().to_vec()], window: window.max(1), num_gss_handles }
    }

    /// The SSV for what `EXCHANGE_ID` asked and the server granted: the
    /// server's choices index the lists the client sent.
    ///
    /// `None` when the server chose an algorithm this module does not have,
    /// one the client never offered, a forbidden hash/cipher pairing
    /// (RFC 8881 sec. 18.35.3 Table 21: hash shorter than cipher key), an
    /// empty SSV length, or a `spi_window` outside `1..=asked.window`.
    #[must_use]
    pub fn negotiated(asked: &SsvSpParms4, granted: &SsvProtInfo4) -> Option<Self> {
        if granted.ssv_len == 0 || granted.window == 0 || granted.window > asked.window {
            return None;
        }
        let hash = SsvHash::from_oid(asked.hash_algs.get(granted.hash_alg as usize)?)?;
        let cipher = SsvCipher::from_oid(asked.encr_algs.get(granted.encr_alg as usize)?)?;
        if hash.output_len() < cipher.key_len() {
            return None;
        }
        Some(Self { hash, cipher, value: vec![0; granted.ssv_len as usize], sequence: 0, window: granted.window, history: VecDeque::new(), handles: granted.handles.clone() })
    }

    /// The hash in use.
    #[must_use]
    pub const fn hash(&self) -> SsvHash {
        self.hash
    }

    /// The cipher negotiated.
    #[must_use]
    pub const fn cipher(&self) -> SsvCipher {
        self.cipher
    }

    /// Bytes in the SSV.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.value.len()
    }

    /// Whether the SSV has no bytes at all, which no server grants.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// The SSV's version: zero until the first `SET_SSV`, one more with
    /// each. It is the `ssv_seq` of the mechanism's tokens.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Number of concurrent SSV versions kept (`spi_window`, at least 1).
    #[must_use]
    pub const fn window(&self) -> u32 {
        self.window
    }

    /// RPCSEC_GSS context handles granted by `EXCHANGE_ID` (`spi_handles`).
    #[must_use]
    pub fn handles(&self) -> &[Vec<u8>] {
        &self.handles
    }

    fn value_for_seq(&self, sequence: u32) -> Option<&[u8]> {
        if sequence == 0 {
            return None;
        }
        if sequence == self.sequence {
            return Some(&self.value);
        }
        self.history.iter().rev().find(|(seq, _)| *seq == sequence).map(|(_, val)| val.as_slice())
    }

    fn subkey_from(&self, ssv_value: &[u8], which: SsvSubkey) -> Vec<u8> {
        let mut key = self.hash.hmac(ssv_value, &which.as_u32().to_be_bytes());
        key.truncate(self.cipher.key_len());
        key
    }

    /// A subkey: the HMAC of the XDR-encoded `ssv_subkey4` value under the
    /// current SSV, cut to the cipher's key length when longer (RFC 8881
    /// sec. 2.10.9).
    #[must_use]
    pub fn subkey(&self, which: SsvSubkey) -> Vec<u8> {
        self.subkey_from(&self.value, which)
    }

    /// A subkey derived from SSV version `sequence`, if that version is
    /// still within the active window (and nonzero).
    #[must_use]
    pub fn subkey_for(&self, sequence: u32, which: SsvSubkey) -> Option<Vec<u8>> {
        self.value_for_seq(sequence).map(|val| self.subkey_from(val, which))
    }

    /// `ssa_digest` for a `SET_SSV` sent behind `sequence`: the HMAC, under
    /// the client-to-server integrity subkey of the SSV as it is now, of
    /// the SEQUENCE arguments (`ssa_digest_input4`, RFC 8881 sec. 18.47.3).
    ///
    /// `None` when `sequence` is not a SEQUENCE operation.
    #[must_use]
    pub fn request_digest(&self, sequence: &ArgOp) -> Option<Vec<u8>> {
        let ArgOp::Sequence { sessionid, sequenceid, slotid, highest_slotid, cachethis } = sequence else {
            return None;
        };
        let input = encode_to_vec(|e| {
            e.fixed(sessionid);
            e.u32(*sequenceid);
            e.u32(*slotid);
            e.u32(*highest_slotid);
            e.bool(*cachethis);
        })
        .ok()?;
        Some(self.hash.hmac(&self.subkey(SsvSubkey::MicFromClient), &input))
    }

    /// Apply a `SET_SSV`: the new SSV is the exclusive-or of the old one
    /// and `ssa_ssv` (RFC 8881 sec. 18.47.3).
    ///
    /// Returns false, changing nothing, when `ssa_ssv` is not the SSV's
    /// length: the server refuses such a request, and applying part of it
    /// here would leave the two sides with different secrets.
    pub fn update(&mut self, ssa_ssv: &[u8]) -> bool {
        if ssa_ssv.len() != self.value.len() {
            return false;
        }
        let max_history = (self.window as usize).saturating_sub(1);
        if self.sequence > 0 && max_history > 0 {
            while self.history.len() >= max_history {
                let _evicted = self.history.pop_front();
            }
            self.history.push_back((self.sequence, self.value.clone()));
        }
        for (byte, change) in self.value.iter_mut().zip(ssa_ssv) {
            *byte ^= change;
        }
        self.sequence = self.sequence.wrapping_add(1);
        true
    }

    /// `ssr_digest` as the server should have computed it for a `SET_SSV`
    /// whose SEQUENCE returned `sequence_result`: the HMAC, under the
    /// server-to-client integrity subkey of the SSV after the update, of
    /// the SEQUENCE result (`ssr_digest_input4`).
    ///
    /// `None` when `sequence_result` is not a SEQUENCE result.
    #[must_use]
    pub fn reply_digest(&self, sequence_result: &ResOpData) -> Option<Vec<u8>> {
        let ResOpData::Sequence { sessionid, sequenceid, slotid, highest_slotid, target_highest_slotid, status_flags } = sequence_result else {
            return None;
        };
        let input = encode_to_vec(|e| {
            // SEQUENCE4res is a union: NFS4_OK, then the result.
            e.u32(0);
            e.fixed(sessionid);
            e.u32(*sequenceid);
            e.u32(*slotid);
            e.u32(*highest_slotid);
            e.u32(*target_highest_slotid);
            e.u32(*status_flags);
        })
        .ok()?;
        Some(self.hash.hmac(&self.subkey(SsvSubkey::MicFromServer), &input))
    }

    /// Whether `digest` is the `ssr_digest` the server owes for
    /// `sequence_result`.
    #[must_use]
    pub fn reply_digest_matches(&self, sequence_result: &ResOpData, digest: &[u8]) -> bool {
        self.reply_digest(sequence_result).is_some_and(|expected| same(&expected, digest))
    }

    /// The HMAC of a message integrity token: over `ssv_mic_plain_tkn4`,
    /// the SSV's version and the message.
    fn mic_hmac_with(&self, sequence: u32, ssv_value: &[u8], subkey: SsvSubkey, message: &[u8]) -> Option<Vec<u8>> {
        let plain = encode_to_vec(|e| {
            e.u32(sequence);
            e.opaque(message);
        })
        .ok()?;
        Some(self.hash.hmac(&self.subkey_from(ssv_value, subkey), &plain))
    }

    /// The message integrity token (`ssv_mic_tkn4`, what `GSS_GetMIC`
    /// emits) for a message the client sends.
    ///
    /// `None` before the first `SET_SSV`, when the mechanism may emit no
    /// token (RFC 8881 sec. 2.10.9), and for a message too long for XDR to
    /// count.
    #[must_use]
    pub fn mic(&self, message: &[u8]) -> Option<Vec<u8>> {
        if self.sequence == 0 {
            return None;
        }
        let hmac = self.mic_hmac_with(self.sequence, &self.value, SsvSubkey::MicFromClient, message)?;
        encode_to_vec(|e| {
            e.u32(self.sequence);
            e.opaque(&hmac);
        })
        .ok()
    }

    /// Whether `token` is the server's message integrity token for
    /// `message`, made with an SSV version inside the active window.
    ///
    /// Always returns `false` before the first `SET_SSV` (`ssv_seq == 0` is
    /// forbidden by RFC 8881 sec. 2.10.9).
    #[must_use]
    pub fn verify_mic(&self, message: &[u8], token: &[u8]) -> bool {
        let Ok((sequence, hmac)) = decode_exact(token, |d| Ok((d.u32()?, d.opaque()?))) else {
            return false;
        };
        let Some(ssv_value) = self.value_for_seq(sequence) else {
            return false;
        };
        self.mic_hmac_with(sequence, ssv_value, SsvSubkey::MicFromServer, message).is_some_and(|expected| same(&expected, &hmac))
    }

    /// The sealed token (`ssv_seal_cipher_tkn4`, what `GSS_Wrap` emits)
    /// for a message the client sends: the message encrypted, with an HMAC
    /// over what was encrypted.
    ///
    /// `confounder` is random bytes, of any length, that go in front of the
    /// message; `iv` is the initialization vector, which MUST be
    /// unpredictable for every token sealed under one SSV (RFC 8881
    /// sec. 2.10.9). Both are the caller's to supply: this crate draws no
    /// randomness of its own.
    ///
    /// `None` before the first `SET_SSV`, when the mechanism may emit no
    /// token; when the hash's output is shorter than the cipher's key, a
    /// pairing `EXCHANGE_ID` may not negotiate (RFC 8881 sec. 18.35.3); and
    /// for a message too long for XDR to count.
    #[must_use]
    pub fn seal(&self, message: &[u8], confounder: &[u8], iv: [u8; BLOCK_LEN]) -> Option<Vec<u8>> {
        self.seal_as(SsvSubkey::SealFromClient, SsvSubkey::MicFromClient, message, confounder, iv)
    }

    /// The message in `token`, a sealed token the server made with an SSV
    /// version inside the active window.
    ///
    /// `None` when it is not one: made with a version outside the window,
    /// not whole blocks, failing its HMAC, or not holding a well-formed
    /// `ssv_seal_plain_tkn4`. Nothing decrypted is looked at before the
    /// HMAC over it has been checked.
    #[must_use]
    pub fn unseal(&self, token: &[u8]) -> Option<Vec<u8>> {
        self.unseal_as(SsvSubkey::SealFromServer, SsvSubkey::MicFromServer, token)
    }

    fn seal_as(&self, seal: SsvSubkey, mic: SsvSubkey, message: &[u8], confounder: &[u8], iv: [u8; BLOCK_LEN]) -> Option<Vec<u8>> {
        if self.sequence == 0 {
            return None;
        }
        // ssv_seal_plain_tkn4. Its last field, sspt_pad, exists to bring
        // the encoding to whole blocks: everything before the pad's bytes
        // is a multiple of four long, so a pad of 0, 4, 8 or 12 zero bytes
        // does it.
        let before_pad = encode_to_vec(|e| {
            e.opaque(confounder);
            e.u32(self.sequence);
            e.opaque(message);
        })
        .ok()?;
        let pad = (BLOCK_LEN - (before_pad.len() + 4) % BLOCK_LEN) % BLOCK_LEN;
        let mut plain = before_pad;
        plain.extend_from_slice(&u32::try_from(pad).ok()?.to_be_bytes());
        plain.resize(plain.len() + pad, 0);

        let encrypted = self.cipher.cbc_encrypt(&self.subkey(seal), iv, &plain)?;
        let hmac = self.hash.hmac(&self.subkey(mic), &plain);
        encode_to_vec(|e| {
            e.u32(self.sequence);
            e.opaque(&iv);
            e.opaque(&encrypted);
            e.opaque(&hmac);
        })
        .ok()
    }

    fn unseal_as(&self, seal: SsvSubkey, mic: SsvSubkey, token: &[u8]) -> Option<Vec<u8>> {
        let (sequence, iv, encrypted, hmac) = decode_exact(token, |d| Ok((d.u32()?, d.opaque()?, d.opaque()?, d.opaque()?))).ok()?;
        let ssv_value = self.value_for_seq(sequence)?;
        let plain = self.cipher.cbc_decrypt(&self.subkey_from(ssv_value, seal), iv.try_into().ok()?, &encrypted)?;
        if !same(&self.hash.hmac(&self.subkey_from(ssv_value, mic), &plain), &hmac) {
            return None;
        }
        let (inner_sequence, message) = decode_exact(&plain, |d| {
            let _confounder = d.opaque()?;
            let inner_sequence = d.u32()?;
            let message = d.opaque()?;
            let _pad = d.opaque()?;
            Ok((inner_sequence, message))
        })
        .ok()?;
        (inner_sequence == sequence).then_some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 4231 sec. 4.2, 4.3 and 4.7: a short key, a key shorter than the
    /// output, and a key longer than a block.
    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        let cases: [(Vec<u8>, &[u8], [&str; 4]); 3] = [
            (
                vec![0x0b; 20],
                b"Hi There",
                [
                    "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
                    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                    "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                    "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
                ],
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?",
                [
                    "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                    "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
                    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
                ],
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                [
                    "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
                    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                    "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
                    "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
                ],
            ),
        ];
        for (key, data, expected) in cases {
            for (hash, want) in [SsvHash::Sha224, SsvHash::Sha256, SsvHash::Sha384, SsvHash::Sha512].into_iter().zip(expected) {
                assert_eq!(hash.hmac(&key, data), hex(want), "{hash:?} with a {}-byte key", key.len());
                assert_eq!(hash.hmac(&key, data).len(), hash.output_len());
            }
        }
    }

    #[test]
    fn algorithms_are_named_by_their_oids() {
        // id-sha256 is 2.16.840.1.101.3.4.2.1 and id-aes256-CBC
        // 2.16.840.1.101.3.4.1.42, here in DER.
        assert_eq!(SsvHash::Sha256.oid(), [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
        assert_eq!(SsvCipher::Aes256.oid(), [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]);
        for hash in [SsvHash::Sha224, SsvHash::Sha256, SsvHash::Sha384, SsvHash::Sha512] {
            assert_eq!(SsvHash::from_oid(&hash.oid()), Some(hash));
            // With the DER tag and length in front, as some peers send it.
            assert_eq!(SsvHash::from_oid(&[[0x06, 0x09].as_slice(), &hash.oid()].concat()), Some(hash));
            assert_eq!(SsvCipher::from_oid(&hash.oid()), None, "a hash is not a cipher");
        }
        for (cipher, key_len) in [(SsvCipher::Aes128, 16), (SsvCipher::Aes192, 24), (SsvCipher::Aes256, 32)] {
            assert_eq!((SsvCipher::from_oid(&cipher.oid()), cipher.key_len()), (Some(cipher), key_len));
        }
        // id-sha1 (1.3.14.3.2.26) is not offered, and nonsense is nothing.
        assert_eq!(SsvHash::from_oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]), None);
        assert_eq!(SsvHash::from_oid(&[]), None);
        assert_eq!(SsvHash::from_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02]), None);
    }

    #[test]
    fn the_server_s_choices_index_what_the_client_offered() {
        let asked = SsvSpParms4 { ops: StateProtectOps4::default(), hash_algs: vec![SsvHash::Sha512.oid().to_vec(), SsvHash::Sha256.oid().to_vec()], encr_algs: vec![SsvCipher::Aes256.oid().to_vec(), SsvCipher::Aes128.oid().to_vec()], window: 4, num_gss_handles: 0 };
        let granted = |hash_alg, encr_alg| SsvProtInfo4 { ops: StateProtectOps4::default(), hash_alg, encr_alg, ssv_len: 24, window: 4, handles: Vec::new() };
        let ssv = Ssv::negotiated(&asked, &granted(1, 1)).unwrap();
        assert_eq!((ssv.hash(), ssv.cipher(), ssv.len(), ssv.sequence(), ssv.is_empty()), (SsvHash::Sha256, SsvCipher::Aes128, 24, 0, false));
        assert_eq!(Ssv::negotiated(&asked, &granted(2, 0)), None, "an index past the offer");
        assert!(!format!("{ssv:?}").contains("value"), "the secret stays out of debug output");
    }

    /// A subkey is HMAC(SSV, XDR(subkey number)), cut to the cipher's key.
    #[test]
    fn subkeys_are_derived_and_cut_to_the_cipher_key() {
        let ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 32);
        let mic = ssv.subkey(SsvSubkey::MicFromClient);
        assert_eq!(mic, SsvHash::Sha256.hmac(&[0; 32], &[0, 0, 0, 1]));
        assert_eq!(mic.len(), 32);
        assert_ne!(mic, ssv.subkey(SsvSubkey::MicFromServer));
        assert_eq!(ssv.subkey(SsvSubkey::SealFromServer), SsvHash::Sha256.hmac(&[0; 32], &[0, 0, 0, 4]));

        // SHA-512 gives 64 bytes; AES-128 takes the first 16.
        let short = Ssv::new(SsvHash::Sha512, SsvCipher::Aes128, 32);
        assert_eq!(short.subkey(SsvSubkey::MicFromClient), SsvHash::Sha512.hmac(&[0; 32], &[0, 0, 0, 1])[..16]);
    }

    #[test]
    fn set_ssv_digests_cover_the_sequence_and_follow_the_update() {
        let mut ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 4);
        let sequence = ArgOp::Sequence { sessionid: [0xAB; 16], sequenceid: 7, slotid: 1, highest_slotid: 3, cachethis: true };
        // SEQUENCE4args: session, sequence, slot, highest slot, cachethis.
        let args = [[0xAB; 16].as_slice(), &[0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 1]].concat();
        assert_eq!(ssv.request_digest(&sequence).unwrap(), SsvHash::Sha256.hmac(&ssv.subkey(SsvSubkey::MicFromClient), &args));
        assert_eq!(ssv.request_digest(&ArgOp::Getfh), None);

        // The new SSV is the old XOR the argument; a wrong length changes
        // nothing.
        assert!(!ssv.update(&[1, 2, 3]));
        assert_eq!(ssv.sequence(), 0);
        let before = ssv.subkey(SsvSubkey::MicFromServer);
        assert!(ssv.update(&[1, 2, 3, 4]));
        assert_eq!(ssv.sequence(), 1);
        assert_ne!(ssv.subkey(SsvSubkey::MicFromServer), before, "the subkeys follow the SSV");
        assert_eq!(ssv.subkey(SsvSubkey::MicFromServer), SsvHash::Sha256.hmac(&[1, 2, 3, 4], &[0, 0, 0, 2]));
        assert!(ssv.update(&[1, 2, 3, 4]));
        assert_eq!(ssv.subkey(SsvSubkey::MicFromServer), before, "XOR with the same value twice is the original");

        // SEQUENCE4res: NFS4_OK, then the result's six fields.
        let result = ResOpData::Sequence { sessionid: [0xAB; 16], sequenceid: 7, slotid: 1, highest_slotid: 3, target_highest_slotid: 3, status_flags: 0 };
        let res = [[0, 0, 0, 0].as_slice(), &[0xAB; 16], &[0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 0]].concat();
        let digest = SsvHash::Sha256.hmac(&ssv.subkey(SsvSubkey::MicFromServer), &res);
        assert_eq!(ssv.reply_digest(&result).unwrap(), digest);
        assert!(ssv.reply_digest_matches(&result, &digest));
        let mut forged = digest.clone();
        forged[0] ^= 1;
        assert!(!ssv.reply_digest_matches(&result, &forged));
        assert!(!ssv.reply_digest_matches(&result, &digest[..31]));
        assert!(!ssv.reply_digest_matches(&ResOpData::None, &digest));
    }

    /// The integrity token: the SSV's version, then the HMAC over that
    /// version and the message as an opaque.
    #[test]
    fn mic_tokens_bind_the_message_to_the_ssv_version() {
        let mut ssv = Ssv::new(SsvHash::Sha224, SsvCipher::Aes256, 8);
        assert!(ssv.update(&[9; 8]));
        let token = ssv.mic(b"hello").unwrap();
        // ssv_mic_plain_tkn4 { 1, "hello" }: the version, a length, the
        // bytes, three bytes of padding.
        let plain = [0, 0, 0, 1, 0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o', 0, 0, 0];
        let hmac = SsvHash::Sha224.hmac(&ssv.subkey(SsvSubkey::MicFromClient), &plain);
        assert_eq!(token, [[0, 0, 0, 1, 0, 0, 0, 28].as_slice(), &hmac].concat());

        // The server's token is made with the other subkey.
        let from_server = [[0, 0, 0, 1, 0, 0, 0, 28].as_slice(), &SsvHash::Sha224.hmac(&ssv.subkey(SsvSubkey::MicFromServer), &plain)].concat();
        assert!(ssv.verify_mic(b"hello", &from_server));
        assert!(!ssv.verify_mic(b"hellp", &from_server), "another message");
        assert!(!ssv.verify_mic(b"hello", &token), "the client's own token is not the server's");
        assert!(!ssv.verify_mic(b"hello", &from_server[..20]), "cut short");
        let mut old = from_server.clone();
        old[3] = 0;
        assert!(!ssv.verify_mic(b"hello", &old), "another version of the SSV");
        assert!(!ssv.verify_mic(b"hello", &[]));
    }

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes().chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    /// AES-CBC against published vectors: RFC 3602 sec. 4 cases 1 and 2
    /// for 128-bit keys, NIST SP 800-38A F.2.3 and F.2.5 for 192 and 256.
    #[test]
    fn cbc_matches_the_published_vectors() {
        let check = |cipher: SsvCipher, key: &str, iv: &str, plain: &[u8], encrypted: &str| {
            let (key, iv, encrypted) = (unhex(key), <[u8; BLOCK_LEN]>::try_from(unhex(iv)).unwrap(), unhex(encrypted));
            assert_eq!(cipher.cbc_encrypt(&key, iv, plain).unwrap(), encrypted, "{cipher:?} encrypts");
            assert_eq!(cipher.cbc_decrypt(&key, iv, &encrypted).unwrap(), plain, "{cipher:?} decrypts");
        };
        check(SsvCipher::Aes128, "06a9214036b8a15b512e03d534120006", "3dafba429d9eb430b422da802c9fac41", b"Single block msg", "e353779c1079aeb82708942dbe77181a");
        let counting: Vec<u8> = (0..32).collect();
        check(SsvCipher::Aes128, "c286696d887c9aa0611bbb3e2025a45a", "562e17996d093d28ddb3ba695a2e6f58", &counting, "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1");

        let nist_iv = "000102030405060708090a0b0c0d0e0f";
        let nist_plain = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        check(SsvCipher::Aes192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", nist_iv, &nist_plain, "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a");
        check(SsvCipher::Aes256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", nist_iv, &nist_plain, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");

        // A key of another cipher's length, and data that is not whole blocks.
        assert_eq!(SsvCipher::Aes256.cbc_encrypt(&[0; 16], [0; BLOCK_LEN], &[0; 16]), None);
        assert_eq!(SsvCipher::Aes128.cbc_encrypt(&[0; 16], [0; BLOCK_LEN], &[0; 17]), None);
        assert_eq!(SsvCipher::Aes128.cbc_decrypt(&[0; 16], [0; BLOCK_LEN], &[0; 15]), None);
    }

    /// The sealed token of RFC 8881 sec. 2.10.9's worked example: a
    /// three-byte confounder and fifteen bytes of message make 48 bytes to
    /// encrypt, twelve of them padding.
    #[test]
    fn a_sealed_token_is_laid_out_as_the_rfc_works_it_out() {
        let mut ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 32);
        assert_eq!(ssv.seal(b"fifteen bytes..", b"abc", [7; BLOCK_LEN]), None, "no token before the first SET_SSV");
        assert_eq!(ssv.mic(b"hello"), None, "nor an integrity token");
        assert!(ssv.update(&[0x5c; 32]));
        let token = ssv.seal(b"fifteen bytes..", b"abc", [7; BLOCK_LEN]).unwrap();

        // ssv_seal_cipher_tkn4: the version, the IV, the ciphertext, the HMAC.
        let (sequence, iv, encrypted, hmac) = decode_exact(&token, |d| Ok((d.u32()?, d.opaque()?, d.opaque()?, d.opaque()?))).unwrap();
        assert_eq!((sequence, iv.as_slice(), encrypted.len(), hmac.len()), (1, [7; BLOCK_LEN].as_slice(), 48, 32));

        // What was encrypted, under the client-to-server sealing subkey.
        let plain = SsvCipher::Aes256.cbc_decrypt(&ssv.subkey(SsvSubkey::SealFromClient), [7; BLOCK_LEN], &encrypted).unwrap();
        let mut expected = vec![0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 0, 0, 1, 0, 0, 0, 15];
        expected.extend_from_slice(b"fifteen bytes..\0");
        expected.extend_from_slice(&[0, 0, 0, 12]);
        expected.extend_from_slice(&[0; 12]);
        assert_eq!(plain, expected);
        // The HMAC is over the same bytes, under the integrity subkey.
        assert_eq!(hmac, SsvHash::Sha256.hmac(&ssv.subkey(SsvSubkey::MicFromClient), &plain));
    }

    /// Every message length pads to whole blocks and comes back unchanged.
    #[test]
    fn sealed_tokens_open_again_at_every_length() {
        for (hash, cipher) in [(SsvHash::Sha256, SsvCipher::Aes128), (SsvHash::Sha256, SsvCipher::Aes192), (SsvHash::Sha256, SsvCipher::Aes256), (SsvHash::Sha512, SsvCipher::Aes256)] {
            let mut ssv = Ssv::new(hash, cipher, 32);
            assert!(ssv.update(&[3; 32]));
            for len in 0..70 {
                let message: Vec<u8> = (0..len).collect();
                let confounder = vec![0xc0; usize::from(len % 9)];
                // What the server would send, the client opens.
                let token = ssv.seal_as(SsvSubkey::SealFromServer, SsvSubkey::MicFromServer, &message, &confounder, [len; BLOCK_LEN]).unwrap();
                assert_eq!(ssv.unseal(&token), Some(message.clone()), "{cipher:?}, {len} bytes");
                // What the client sends, the server would open.
                let sent = ssv.seal(&message, &confounder, [len; BLOCK_LEN]).unwrap();
                assert_eq!(ssv.unseal_as(SsvSubkey::SealFromClient, SsvSubkey::MicFromClient, &sent), Some(message));
                assert_eq!(ssv.unseal(&sent), None, "the client's own token is not the server's");
            }
        }
    }

    #[test]
    fn a_sealed_token_that_was_altered_does_not_open() {
        let mut ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 32);
        assert!(ssv.update(&[3; 32]));
        let token = ssv.seal_as(SsvSubkey::SealFromServer, SsvSubkey::MicFromServer, b"a secret", b"salt", [9; BLOCK_LEN]).unwrap();
        assert_eq!(ssv.unseal(&token).as_deref(), Some(b"a secret".as_slice()));

        // Any one byte changed -- version, IV, ciphertext, HMAC or a
        // length -- and the token is refused.
        for at in 0..token.len() {
            let mut altered = token.clone();
            altered[at] ^= 0x01;
            assert_eq!(ssv.unseal(&altered), None, "byte {at} altered");
        }
        assert_eq!(ssv.unseal(&token[..token.len() - 4]), None, "cut short");
        assert_eq!(ssv.unseal(&[]), None);

        // After the next SET_SSV the token is of an old version.
        assert!(ssv.update(&[1; 32]));
        assert_eq!(ssv.unseal(&token), None);

        // A hash shorter than the cipher's key cannot key it.
        let mut short = Ssv::new(SsvHash::Sha224, SsvCipher::Aes256, 28);
        assert!(short.update(&[1; 28]));
        assert_eq!(short.seal(b"x", b"", [0; BLOCK_LEN]), None);
    }

    #[test]
    fn verify_mic_rejects_sequence_zero() {
        // RFC 8881 sec. 2.10.9: no SSV tokens are valid before the first SET_SSV.
        let ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 32);
        let plain = [0, 0, 0, 0, 0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o', 0, 0, 0];
        let hmac = SsvHash::Sha256.hmac(&ssv.subkey(SsvSubkey::MicFromServer), &plain);
        let forged_zero = [[0, 0, 0, 0, 0, 0, 0, 32].as_slice(), &hmac].concat();
        assert!(!ssv.verify_mic(b"hello", &forged_zero));
        assert_eq!(ssv.subkey_for(0, SsvSubkey::MicFromServer), None);
    }

    #[test]
    fn ssv_window_retains_recent_versions_and_evicts_older_ones() {
        let mut ssv = Ssv::with_window(SsvHash::Sha256, SsvCipher::Aes256, 16, 2);
        assert_eq!(ssv.window(), 2);
        assert!(ssv.update(&[0x11; 16])); // seq 1
        let plain1 = encode_to_vec(|e| {
            e.u32(1);
            e.opaque(b"msg1");
        })
        .unwrap();
        let mic1 = encode_to_vec(|e| {
            e.u32(1);
            e.opaque(&SsvHash::Sha256.hmac(&ssv.subkey(SsvSubkey::MicFromServer), &plain1));
        })
        .unwrap();
        let sealed1 = ssv.seal_as(SsvSubkey::SealFromServer, SsvSubkey::MicFromServer, b"msg1", b"c", [1; BLOCK_LEN]).unwrap();

        // Advance to seq 2: seq 1 is still inside the 2-version window.
        assert!(ssv.update(&[0x22; 16]));
        assert!(ssv.verify_mic(b"msg1", &mic1));
        assert_eq!(ssv.unseal(&sealed1).as_deref(), Some(b"msg1".as_slice()));
        assert!(ssv.subkey_for(1, SsvSubkey::MicFromServer).is_some());

        // Advance to seq 3: seq 1 falls outside the 2-version window.
        assert!(ssv.update(&[0x33; 16]));
        assert!(!ssv.verify_mic(b"msg1", &mic1));
        assert_eq!(ssv.unseal(&sealed1), None);
        assert!(ssv.subkey_for(1, SsvSubkey::MicFromServer).is_none());
        assert!(ssv.subkey_for(2, SsvSubkey::MicFromServer).is_some());
    }

    #[test]
    fn negotiated_validates_table_21_window_and_length() {
        let asked = Ssv::default_sp_parms(StateProtectOps4::default(), 3, 2);
        let ok_grant = SsvProtInfo4 { ops: StateProtectOps4::default(), hash_alg: 0, encr_alg: 0, ssv_len: 32, window: 2, handles: vec![vec![1, 2]] };
        let ssv = Ssv::negotiated(&asked, &ok_grant).unwrap();
        assert_eq!((ssv.window(), ssv.handles()), (2, &[vec![1, 2]][..]));

        // Zero ssv_len, zero window, or window > asked.window are refused.
        assert_eq!(Ssv::negotiated(&asked, &SsvProtInfo4 { ssv_len: 0, ..ok_grant.clone() }), None);
        assert_eq!(Ssv::negotiated(&asked, &SsvProtInfo4 { window: 0, ..ok_grant.clone() }), None);
        assert_eq!(Ssv::negotiated(&asked, &SsvProtInfo4 { window: 4, ..ok_grant }), None);

        // RFC 8881 Table 21: SHA-224 (28 bytes) MUST NOT combine with AES-256 (32 bytes).
        let bad_pair_offer = SsvSpParms4 { ops: StateProtectOps4::default(), hash_algs: vec![SsvHash::Sha224.oid().to_vec()], encr_algs: vec![SsvCipher::Aes256.oid().to_vec()], window: 1, num_gss_handles: 0 };
        let bad_pair_grant = SsvProtInfo4 { ops: StateProtectOps4::default(), hash_alg: 0, encr_alg: 0, ssv_len: 28, window: 1, handles: Vec::new() };
        assert_eq!(Ssv::negotiated(&bad_pair_offer, &bad_pair_grant), None);

        // SSV mechanism OID check.
        let sec = crate::wire::SecInfoEntry { flavor: crate::wire::RPCSEC_GSS, gss_oid: Some(SSV_MECH_OID.to_vec()), gss_qop: Some(0), gss_service: Some(crate::wire::RPC_GSS_SVC_INTEGRITY) };
        assert!(sec.is_ssv_mech());
    }
}
