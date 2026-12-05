//! Kerberos encryption profiles: AES-CTS-HMAC-SHA1-96, RC4-HMAC,
//! key derivation, nfold, string-to-key.
//! Ported from kerbad/protocol/encryption.py (MIT license, impacket origin).

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as _};
use aes::Aes128;
use aes::Aes256;
use hmac::{Hmac, Mac};
use sha1::Sha1;

fn hmac_sha1(key: &[u8]) -> Hmac<Sha1> {
    <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap()
}

fn hmac_md5(key: &[u8]) -> Hmac<md5::Md5> {
    <Hmac<md5::Md5> as Mac>::new_from_slice(key).unwrap()
}

// ── Enctype constants ───────────────────────────────────────────────

pub const ETYPE_AES256_CTS: i32 = 18;
pub const ETYPE_AES128_CTS: i32 = 17;
pub const ETYPE_RC4_HMAC: i32 = 23;

#[derive(Debug, Clone)]
pub struct Key {
    pub enctype: i32,
    pub contents: Vec<u8>,
}

impl Key {
    pub fn new(enctype: i32, contents: Vec<u8>) -> Self {
        Self { enctype, contents }
    }
}

// ── nfold (RFC 3961) ────────────────────────────────────────────────

fn rotate_right(data: &[u8], nbits: usize) -> Vec<u8> {
    let size = data.len() * 8;
    let nbits = nbits % size;
    if nbits == 0 {
        return data.to_vec();
    }
    let byte_shift = nbits / 8;
    let bit_shift = nbits % 8;
    let mut result = vec![0u8; data.len()];
    for i in 0..data.len() {
        let src = (i + data.len() - byte_shift) % data.len();
        let prev = (src + data.len() - 1) % data.len();
        if bit_shift == 0 {
            result[i] = data[src];
        } else {
            result[i] = (data[src] >> bit_shift) | (data[prev] << (8 - bit_shift));
        }
    }
    result
}

fn add_ones_complement(a: &[u8], b: &[u8]) -> Vec<u8> {
    let n = a.len();
    let mut v: Vec<u16> = a.iter().zip(b.iter()).map(|(&x, &y)| x as u16 + y as u16).collect();
    while v.iter().any(|&x| x & !0xff != 0) {
        let old = v.clone();
        for i in 0..n {
            let next = (i + 1) % n;
            v[i] = (old[next] >> 8) + (old[i] & 0xff);
        }
    }
    v.iter().map(|&x| x as u8).collect()
}

pub fn nfold(data: &[u8], nbytes: usize) -> Vec<u8> {
    let slen = data.len();
    let lcm = slen * nbytes / gcd(slen, nbytes);
    let mut bigstr = Vec::with_capacity(lcm);
    for i in 0..(lcm / slen) {
        bigstr.extend_from_slice(&rotate_right(data, 13 * i));
    }
    let mut result = vec![0u8; nbytes];
    let mut first = true;
    for p in (0..lcm).step_by(nbytes) {
        let slice = &bigstr[p..p + nbytes];
        if first {
            result.copy_from_slice(slice);
            first = false;
        } else {
            result = add_ones_complement(&result, slice);
        }
    }
    result
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 { a } else { gcd(b, a % b) }
}

// ── AES-CBC raw encrypt/decrypt (single key, zero IV) ───────────────

fn aes_cbc_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut blocks: Vec<[u8; 16]> = data
        .chunks(16)
        .map(|c| {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            b
        })
        .collect();

    let mut prev = [0u8; 16];
    if key.len() == 32 {
        let cipher = Aes256::new(key.into());
        for block in &mut blocks {
            xor_block(block, &prev);
            cipher.encrypt_block(block.into());
            prev = *block;
        }
    } else {
        let cipher = Aes128::new(key.into());
        for block in &mut blocks {
            xor_block(block, &prev);
            cipher.encrypt_block(block.into());
            prev = *block;
        }
    }
    blocks.iter().flat_map(|b| b.iter().copied()).collect()
}

fn aes_ecb_decrypt_block(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    if key.len() == 32 {
        let cipher = Aes256::new(key.into());
        cipher.decrypt_block((&mut out).into());
    } else {
        let cipher = Aes128::new(key.into());
        cipher.decrypt_block((&mut out).into());
    }
    out
}

fn xor_block(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

// ── AES-CTS basic encrypt/decrypt ───────────────────────────────────

pub fn aes_cts_encrypt(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    assert!(plaintext.len() >= 16);
    let padded = zeropad(plaintext, 16);
    let mut ctext = aes_cbc_encrypt(key, &padded);
    if plaintext.len() > 16 {
        let lastlen = if plaintext.len() % 16 == 0 { 16 } else { plaintext.len() % 16 };
        let ct_len = ctext.len();
        // Swap last two blocks, truncate final to match plaintext
        let second_last = ctext[ct_len - 32..ct_len - 16].to_vec();
        let last = ctext[ct_len - 16..ct_len].to_vec();
        ctext.truncate(ct_len - 32);
        ctext.extend_from_slice(&last);
        ctext.extend_from_slice(&second_last[..lastlen]);
    }
    ctext
}

pub fn aes_cts_decrypt(key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    assert!(ciphertext.len() >= 16);
    if ciphertext.len() == 16 {
        let mut block = [0u8; 16];
        block.copy_from_slice(ciphertext);
        return aes_ecb_decrypt_block(key, &block).to_vec();
    }

    let cblocks: Vec<Vec<u8>> = ciphertext.chunks(16).map(|c| c.to_vec()).collect();
    let lastlen = cblocks.last().unwrap().len();

    let mut prev = [0u8; 16];
    let mut plaintext = Vec::new();

    // CBC-decrypt all but last two blocks
    for b in &cblocks[..cblocks.len() - 2] {
        let mut block = [0u8; 16];
        block.copy_from_slice(b);
        let dec = aes_ecb_decrypt_block(key, &block);
        let mut pt_block = dec;
        xor_block(&mut pt_block, &prev);
        plaintext.extend_from_slice(&pt_block);
        prev = block;
    }

    // Decrypt second-to-last block
    let mut second_last = [0u8; 16];
    second_last.copy_from_slice(&cblocks[cblocks.len() - 2]);
    let b = aes_ecb_decrypt_block(key, &second_last);

    // Last plaintext = left side XOR'd with last (partial) ciphertext
    let mut last_plaintext = vec![0u8; lastlen];
    for i in 0..lastlen {
        last_plaintext[i] = b[i] ^ cblocks.last().unwrap()[i];
    }
    let omitted = &b[lastlen..];

    // Reconstruct final full block
    let mut final_block = [0u8; 16];
    final_block[..lastlen].copy_from_slice(&cblocks.last().unwrap());
    final_block[lastlen..].copy_from_slice(omitted);
    let dec = aes_ecb_decrypt_block(key, &final_block);
    let mut pt_block = dec;
    xor_block(&mut pt_block, &prev);
    plaintext.extend_from_slice(&pt_block);
    plaintext.extend_from_slice(&last_plaintext);

    plaintext
}

fn zeropad(data: &[u8], padsize: usize) -> Vec<u8> {
    let padlen = (padsize - (data.len() % padsize)) % padsize;
    let mut out = data.to_vec();
    out.resize(out.len() + padlen, 0);
    out
}

// ── Key derivation (RFC 3961 simplified profile) ────────────────────

pub fn derive_key(base_key: &Key, constant: &[u8]) -> Key {
    let (blocksize, seedsize) = match base_key.enctype {
        ETYPE_AES256_CTS => (16, 32),
        ETYPE_AES128_CTS => (16, 16),
        _ => panic!("derive_key: unsupported enctype {}", base_key.enctype),
    };

    let folded = nfold(constant, blocksize);
    let mut rndseed = Vec::new();
    let mut plaintext = folded;
    while rndseed.len() < seedsize {
        let ciphertext = aes_cts_encrypt(&base_key.contents, &plaintext);
        rndseed.extend_from_slice(&ciphertext);
        plaintext = ciphertext[..blocksize].to_vec();
    }
    rndseed.truncate(seedsize);
    Key::new(base_key.enctype, rndseed)
}

// ── Simplified profile encrypt/decrypt (RFC 3961) ───────────────────

pub fn encrypt(key: &Key, keyusage: i32, plaintext: &[u8]) -> Vec<u8> {
    let ki = derive_key(key, &usage_bytes(keyusage, 0x55));
    let ke = derive_key(key, &usage_bytes(keyusage, 0xAA));

    let mut confounder = [0u8; 16];
    getrandom::fill(&mut confounder).expect("getrandom");

    let mut basic_plaintext = Vec::new();
    basic_plaintext.extend_from_slice(&confounder);
    basic_plaintext.extend_from_slice(plaintext);

    let mut mac = hmac_sha1(&ki.contents);
    mac.update(&basic_plaintext);
    let hmac_result = mac.finalize().into_bytes();

    let mut result = aes_cts_encrypt(&ke.contents, &basic_plaintext);
    result.extend_from_slice(&hmac_result[..12]);
    result
}

pub fn decrypt(key: &Key, keyusage: i32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 28 {
        return Err("ciphertext too short".into());
    }
    let ki = derive_key(key, &usage_bytes(keyusage, 0x55));
    let ke = derive_key(key, &usage_bytes(keyusage, 0xAA));

    let (basic_ctext, mac) = ciphertext.split_at(ciphertext.len() - 12);
    let basic_plaintext = aes_cts_decrypt(&ke.contents, basic_ctext);

    let mut hmac = hmac_sha1(&ki.contents);
    hmac.update(&basic_plaintext);
    let expected = hmac.finalize().into_bytes();
    if !constant_time_eq(mac, &expected[..12]) {
        return Err("checksum verification failed".into());
    }
    // Discard the 16-byte confounder
    Ok(basic_plaintext[16..].to_vec())
}

fn usage_bytes(keyusage: i32, suffix: u8) -> Vec<u8> {
    let mut v = (keyusage as u32).to_be_bytes().to_vec();
    v.push(suffix);
    v
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut res = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        res |= x ^ y;
    }
    res == 0
}

// ── Checksum (HMAC-SHA1-AES, truncated to 12 bytes) ────────────────

pub fn checksum(key: &Key, keyusage: i32, data: &[u8]) -> Vec<u8> {
    let kc = derive_key(key, &usage_bytes(keyusage, 0x99));
    let mut mac = hmac_sha1(&kc.contents);
    mac.update(data);
    mac.finalize().into_bytes()[..12].to_vec()
}

// ── String-to-key (AES, RFC 3962) ───────────────────────────────────

pub fn string_to_key(enctype: i32, password: &str, salt: &str) -> Key {
    let iterations = 4096u32;
    let seedsize = match enctype {
        ETYPE_AES256_CTS => 32,
        ETYPE_AES128_CTS => 16,
        _ => panic!("unsupported enctype for string_to_key"),
    };
    let seed = pbkdf2_sha1(password.as_bytes(), salt.as_bytes(), iterations, seedsize);
    let tkey = Key::new(enctype, seed);
    derive_key(&tkey, b"kerberos")
}

fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut result = vec![0u8; dk_len];
    let mut block = 1u32;
    let mut offset = 0;
    while offset < dk_len {
        let mut mac = hmac_sha1(password);
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u = mac.finalize().into_bytes().to_vec();
        let mut dk_block = u.clone();
        for _ in 1..iterations {
            let mut mac = hmac_sha1(password);
            mac.update(&u);
            u = mac.finalize().into_bytes().to_vec();
            for j in 0..dk_block.len() {
                dk_block[j] ^= u[j];
            }
        }
        let take = std::cmp::min(dk_block.len(), dk_len - offset);
        result[offset..offset + take].copy_from_slice(&dk_block[..take]);
        offset += take;
        block += 1;
    }
    result
}

// ── RC4-HMAC encryption for Kerberos (etype 23) ────────────────────

pub fn rc4_encrypt(key: &[u8], keyusage: i32, plaintext: &[u8]) -> Vec<u8> {

    let mut confounder = [0u8; 8];
    getrandom::fill(&mut confounder).expect("getrandom");

    let k1 = {
        let mut mac = hmac_md5(key);
        mac.update(&(keyusage as u32).to_le_bytes());
        mac.finalize().into_bytes().to_vec()
    };

    let mut cksum_input = Vec::new();
    cksum_input.extend_from_slice(&confounder);
    cksum_input.extend_from_slice(plaintext);
    let cksum = {
        let mut mac = hmac_md5(&k1);
        mac.update(&cksum_input);
        mac.finalize().into_bytes().to_vec()
    };

    let k3 = {
        let mut mac = hmac_md5(&k1);
        mac.update(&cksum);
        mac.finalize().into_bytes().to_vec()
    };

    let encrypted = crate::network::ntlm::rc4_crypt(&k3, &cksum_input);
    let mut result = cksum;
    result.extend_from_slice(&encrypted);
    result
}

pub fn rc4_decrypt(key: &[u8], keyusage: i32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 24 {
        return Err("RC4 ciphertext too short".into());
    }
    let cksum = &ciphertext[..16];
    let encrypted = &ciphertext[16..];

    let k1 = {
        let mut mac = hmac_md5(key);
        mac.update(&(keyusage as u32).to_le_bytes());
        mac.finalize().into_bytes().to_vec()
    };

    let k3 = {
        let mut mac = hmac_md5(&k1);
        mac.update(cksum);
        mac.finalize().into_bytes().to_vec()
    };

    let decrypted = crate::network::ntlm::rc4_crypt(&k3, encrypted);
    // Verify checksum
    let verify = {
        let mut mac = hmac_md5(&k1);
        mac.update(&decrypted);
        mac.finalize().into_bytes().to_vec()
    };
    if !constant_time_eq(cksum, &verify) {
        return Err("RC4 checksum mismatch".into());
    }
    // Skip 8-byte confounder
    Ok(decrypted[8..].to_vec())
}

// ── Generic encrypt/decrypt dispatching by enctype ──────────────────

pub fn krb_encrypt(key: &Key, keyusage: i32, plaintext: &[u8]) -> Vec<u8> {
    match key.enctype {
        ETYPE_AES128_CTS | ETYPE_AES256_CTS => encrypt(key, keyusage, plaintext),
        ETYPE_RC4_HMAC => rc4_encrypt(&key.contents, keyusage, plaintext),
        _ => panic!("unsupported enctype {}", key.enctype),
    }
}

pub fn krb_decrypt(key: &Key, keyusage: i32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    match key.enctype {
        ETYPE_AES128_CTS | ETYPE_AES256_CTS => decrypt(key, keyusage, ciphertext),
        ETYPE_RC4_HMAC => rc4_decrypt(&key.contents, keyusage, ciphertext),
        _ => Err(format!("unsupported enctype {}", key.enctype)),
    }
}

// ── Raw AES encrypt/decrypt for GSSAPI (no confounder/HMAC wrapper) ─

pub fn krb_encrypt_raw_aes(key: &Key, keyusage: i32, plaintext: &[u8]) -> Vec<u8> {
    let ke = derive_key(key, &usage_bytes(keyusage, 0xAA));
    aes_cts_encrypt(&ke.contents, plaintext)
}

pub fn krb_decrypt_raw_aes(key: &Key, keyusage: i32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let ke = derive_key(key, &usage_bytes(keyusage, 0xAA));
    Ok(aes_cts_decrypt(&ke.contents, ciphertext))
}

pub fn etype_from_key_len(key_len: usize) -> i32 {
    match key_len {
        16 => ETYPE_RC4_HMAC,
        32 => ETYPE_AES256_CTS,
        _ => ETYPE_AES256_CTS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nfold_known() {
        let usage = vec![0u8, 0, 0, 1, 0x55];
        let folded = nfold(&usage, 32);
        assert_eq!(
            hex::encode(&folded),
            "50b9d483351ff8055403ff014fc07ea074a9076a40f00aa807fe029f80fd40e9"
        );
    }

    #[test]
    fn test_aes256_key_derivation() {
        let key = Key::new(
            ETYPE_AES256_CTS,
            hex::decode("b83f2a815e7770a277f2b56b7e6ac128ccf8430ce2104841db66ed3b0320be56").unwrap(),
        );
        let ki = derive_key(&key, &usage_bytes(1, 0x55));
        let ke = derive_key(&key, &usage_bytes(1, 0xAA));
        assert_eq!(
            hex::encode(&ki.contents),
            "1b1058d40aa873eb03e8b285132d660dbc34b924b6fd2804da39e47069af1acd"
        );
        assert_eq!(
            hex::encode(&ke.contents),
            "578ca8eebbd3b13bd578f740604c3d9029a48b898e6e89c6bbb9cb9d10becd1f"
        );
    }

    #[test]
    fn test_aes256_encrypt_decrypt_roundtrip() {
        let key = Key::new(
            ETYPE_AES256_CTS,
            hex::decode("b83f2a815e7770a277f2b56b7e6ac128ccf8430ce2104841db66ed3b0320be56").unwrap(),
        );
        let plaintext = b"Hello World 1234";
        let ciphertext = encrypt(&key, 1, plaintext);
        let decrypted = decrypt(&key, 1, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes256_encrypt_known_vector() {
        // Compare with Python kerbad output: confounder=0x01*16, plaintext="Hello World 1234"
        // Python output: 6fb95b0c4268e9ce0bd63bbe74cab13ee99438892020725f7e744975ba95238467b735a839dab405a505dd82
        let key = Key::new(
            ETYPE_AES256_CTS,
            hex::decode("b83f2a815e7770a277f2b56b7e6ac128ccf8430ce2104841db66ed3b0320be56").unwrap(),
        );
        let ke = derive_key(&key, &usage_bytes(1, 0xAA));
        let ki = derive_key(&key, &usage_bytes(1, 0x55));

        let confounder = [0x01u8; 16];
        let plaintext = b"Hello World 1234";
        let mut basic_plaintext = Vec::new();
        basic_plaintext.extend_from_slice(&confounder);
        basic_plaintext.extend_from_slice(plaintext);

        let ctext = aes_cts_encrypt(&ke.contents, &basic_plaintext);
        let mut mac = hmac_sha1(&ki.contents);
        mac.update(&basic_plaintext);
        let hmac_result = mac.finalize().into_bytes();

        let mut result = ctext;
        result.extend_from_slice(&hmac_result[..12]);
        assert_eq!(
            hex::encode(&result),
            "6fb95b0c4268e9ce0bd63bbe74cab13ee99438892020725f7e744975ba95238467b735a839dab405a505dd82"
        );
    }

    #[test]
    fn test_aes256_encrypt_gssapi_vector() {
        // Compare with kerbad GSS_Wrap encrypt: key_usage=24, confounder=0x01*16
        // plaintext = "Hello World 1234" + 16-byte GSSAPI header (05 04 06 ff 00*12)
        // kerbad output: 310475b86b006815fea419f78a343f8085622f05d392d67e9051940b8ce84e29b003fccfccfa3f3126dde569e46577d3790108d169491576d13c9871
        let key = Key::new(
            ETYPE_AES256_CTS,
            hex::decode("b83f2a815e7770a277f2b56b7e6ac128ccf8430ce2104841db66ed3b0320be56").unwrap(),
        );
        let ke = derive_key(&key, &usage_bytes(24, 0xAA));
        let ki = derive_key(&key, &usage_bytes(24, 0x55));

        let confounder = [0x01u8; 16];
        let mut plaintext = b"Hello World 1234".to_vec();
        plaintext.extend_from_slice(&[0x05, 0x04, 0x06, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        let mut basic_plaintext = Vec::new();
        basic_plaintext.extend_from_slice(&confounder);
        basic_plaintext.extend_from_slice(&plaintext);

        let ctext = aes_cts_encrypt(&ke.contents, &basic_plaintext);
        let mut mac = hmac_sha1(&ki.contents);
        mac.update(&basic_plaintext);
        let hmac_result = mac.finalize().into_bytes();

        let mut result = ctext;
        result.extend_from_slice(&hmac_result[..12]);
        assert_eq!(
            hex::encode(&result),
            "310475b86b006815fea419f78a343f8085622f05d392d67e9051940b8ce84e29b003fccfccfa3f3126dde569e46577d3790108d169491576d13c9871"
        );
    }

    #[test]
    fn test_string_to_key() {
        let key = string_to_key(ETYPE_AES256_CTS, "!Gemma4James!", "CITY.LOCALemma.hayes");
        assert_eq!(
            hex::encode(&key.contents),
            "b83f2a815e7770a277f2b56b7e6ac128ccf8430ce2104841db66ed3b0320be56"
        );
    }
}
