//! The SSV mechanism's two tokens against RFC 8881 sec. 2.10.9.
//!
//! Their layout is read through the RFC's XDR; their keys, HMACs and
//! encryption are worked out here from the RFC's text, with HMAC and CBC
//! written out so that the check owes nothing to the crate's arithmetic.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use nfs_v4::ssv::{BLOCK_LEN, Ssv, SsvCipher, SsvHash};
use sha2::{Digest, Sha256};

use crate::mock::{Args, W};
use crate::oracle::spec;

/// HMAC-SHA-256 (RFC 2104).
fn hmac(key: &[u8], text: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new().chain_update(block.map(|b| b ^ 0x36)).chain_update(text).finalize();
    Sha256::new().chain_update(block.map(|b| b ^ 0x5c)).chain_update(inner).finalize().to_vec()
}

/// AES-256 in CBC mode (NIST SP 800-38A sec. 6.2), one way or the other.
fn cbc(key: &[u8], iv: [u8; BLOCK_LEN], data: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = aes::Aes256::new_from_slice(key).expect("a 32-byte key");
    let mut previous = iv;
    let mut out = Vec::new();
    for block in data.chunks_exact(BLOCK_LEN) {
        let block: [u8; BLOCK_LEN] = block.try_into().expect("a whole block");
        if encrypt {
            let mut buf = std::array::from_fn::<u8, BLOCK_LEN, _>(|i| block[i] ^ previous[i]).into();
            cipher.encrypt_block(&mut buf);
            previous = buf.into();
            out.extend_from_slice(&previous);
        } else {
            let mut buf = block.into();
            cipher.decrypt_block(&mut buf);
            let mixed: [u8; BLOCK_LEN] = buf.into();
            out.extend((0..BLOCK_LEN).map(|i| mixed[i] ^ previous[i]));
            previous = block;
        }
    }
    assert_eq!(out.len(), data.len(), "whole blocks only");
    out
}

/// The value the RFC's XDR gives a member of `ssv_subkey4`.
fn subkey_number(name: &str) -> u32 {
    u32::try_from(spec().constant(name)).expect("a small enumeration value")
}

#[test]
fn ssv_tokens_are_built_as_the_rfc_defines_them() {
    const SECRET: [u8; 32] = [0x5c; 32];
    const MESSAGE: &[u8] = b"an NFSv4.1 message";
    let mut ssv = Ssv::new(SsvHash::Sha256, SsvCipher::Aes256, 32);
    // The SSV starts as zeros, so after one SET_SSV it is what was sent,
    // and its version is 1.
    assert!(ssv.update(&SECRET));
    // A subkey is the HMAC, keyed with the SSV, of its number in XDR. With
    // SHA-256 and AES-256 nothing is cut off.
    let subkey = |name: &str| hmac(&SECRET, &subkey_number(name).to_be_bytes());

    // GSS_GetMIC: ssv_mic_tkn4, its HMAC over ssv_mic_plain_tkn4.
    let token = Args::decode("ssv_mic_tkn4", &ssv.mic(MESSAGE).expect("a token")).expect("the RFC's ssv_mic_tkn4");
    let mic_plain = W::new().u32(1).opaque(MESSAGE).done();
    drop(Args::decode("ssv_mic_plain_tkn4", &mic_plain).expect("the RFC's ssv_mic_plain_tkn4"));
    assert_eq!((token.u32("smt_ssv_seq"), token.bytes("smt_hmac")), (1, hmac(&subkey("SSV4_SUBKEY_MIC_I2T"), &mic_plain)));
    // And the server's, checked by the crate.
    let from_server = W::new().u32(1).opaque(&hmac(&subkey("SSV4_SUBKEY_MIC_T2I"), &mic_plain)).done();
    assert!(ssv.verify_mic(MESSAGE, &from_server));

    // GSS_Wrap: ssv_seal_cipher_tkn4 around an encrypted ssv_seal_plain_tkn4.
    let iv = [0xa5; BLOCK_LEN];
    let token = Args::decode("ssv_seal_cipher_tkn4", &ssv.seal(MESSAGE, b"confounding", iv).expect("a token")).expect("the RFC's ssv_seal_cipher_tkn4");
    assert_eq!((token.u32("ssct_ssv_seq"), token.bytes("ssct_iv")), (1, iv.to_vec()));
    let encrypted = token.bytes("ssct_encr_data");
    assert!(encrypted.len().is_multiple_of(BLOCK_LEN), "whole blocks");
    let plain_bytes = cbc(&subkey("SSV4_SUBKEY_SEAL_I2T"), iv, &encrypted, false);
    let plain = Args::decode("ssv_seal_plain_tkn4", &plain_bytes).expect("the RFC's ssv_seal_plain_tkn4");
    assert_eq!((plain.bytes("sspt_confounder"), plain.u32("sspt_ssv_seq"), plain.bytes("sspt_orig_plain")), (b"confounding".to_vec(), 1, MESSAGE.to_vec()));
    assert!(plain.bytes("sspt_pad").iter().all(|b| *b == 0), "the pad is zero filled");
    assert_eq!(token.bytes("ssct_hmac"), hmac(&subkey("SSV4_SUBKEY_MIC_I2T"), &plain_bytes));

    // The server's sealed token, made here, opens in the crate. Its plain
    // token: 4 + 4 bytes for the confounder, 4 for the version, 4 + 24 for
    // the message, and a pad of 4 + 4 to reach three blocks.
    let reply = b"and the server's reply";
    let plain_bytes = W::new().opaque(b"salt").u32(1).opaque(reply).opaque(&[0; 4]).done();
    assert_eq!(plain_bytes.len(), 3 * BLOCK_LEN);
    drop(Args::decode("ssv_seal_plain_tkn4", &plain_bytes).expect("the RFC's ssv_seal_plain_tkn4"));
    let sealed = W::new().u32(1).opaque(&[0x11; BLOCK_LEN]).opaque(&cbc(&subkey("SSV4_SUBKEY_SEAL_T2I"), [0x11; BLOCK_LEN], &plain_bytes, true)).opaque(&hmac(&subkey("SSV4_SUBKEY_MIC_T2I"), &plain_bytes)).done();
    drop(Args::decode("ssv_seal_cipher_tkn4", &sealed).expect("the RFC's ssv_seal_cipher_tkn4"));
    assert_eq!(ssv.unseal(&sealed).as_deref(), Some(reply.as_slice()));
}
