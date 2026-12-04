//! GSSAPI GSS_Wrap / GSS_Unwrap for Kerberos session encryption.
//! Implements both AES (RFC 4121 §4.2.6) and RC4 (RFC 4757 §7.3) variants.
//! Ported from kerbad/gssapi/gssapi.py.

use super::crypto::{self, Key};

// ── Key usages for GSSAPI (RFC 4121) ────────────────────────────────

const KG_USAGE_ACCEPTOR_SEAL: i32 = 22;
const KG_USAGE_INITIATOR_SEAL: i32 = 24;

// ── GSSAPI session context ──────────────────────────────────────────

pub struct GssapiSession {
    pub session_key: Key,
    send_seq: u64,
    recv_seq: u64,
}

impl GssapiSession {
    pub fn new(session_key: Key, initial_seq: u32) -> Self {
        Self {
            session_key,
            send_seq: initial_seq as u64,
            recv_seq: 0,
        }
    }

    pub fn wrap(&mut self, plaintext: &[u8]) -> Vec<u8> {
        match self.session_key.enctype {
            crypto::ETYPE_AES128_CTS | crypto::ETYPE_AES256_CTS => self.aes_wrap(plaintext),
            crypto::ETYPE_RC4_HMAC => self.rc4_wrap(plaintext),
            _ => panic!("unsupported GSSAPI enctype {}", self.session_key.enctype),
        }
    }

    pub fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, String> {
        match self.session_key.enctype {
            crypto::ETYPE_AES128_CTS | crypto::ETYPE_AES256_CTS => self.aes_unwrap(token),
            crypto::ETYPE_RC4_HMAC => self.rc4_unwrap(token),
            _ => Err(format!(
                "unsupported GSSAPI enctype {}",
                self.session_key.enctype
            )),
        }
    }

    // ── AES GSS_Wrap (RFC 4121 §4.2.6.2) ───────────────────────────

    fn aes_wrap(&mut self, data: &[u8]) -> Vec<u8> {
        let blocksize = 16;
        let pad = (blocksize - (data.len() % blocksize)) & 15;
        let mut padded = data.to_vec();
        padded.resize(padded.len() + pad, 0xFF);

        // Build wrap token header (16 bytes)
        let mut header = [0u8; 16];
        header[0] = 0x05; // TOK_ID
        header[1] = 0x04;
        header[2] = 0x06; // Flags: Sealed | AcceptorSubkey
        header[3] = 0xFF; // Filler
        header[4..6].copy_from_slice(&(pad as u16).to_be_bytes()); // EC
        header[6..8].copy_from_slice(&0u16.to_be_bytes()); // RRC (set to 0 before encryption)
        header[8..16].copy_from_slice(&self.send_seq.to_be_bytes()); // SND_SEQ

        // Encrypt: plaintext = data + padding + header
        let mut to_encrypt = padded.clone();
        to_encrypt.extend_from_slice(&header);

        let cipher_text = crypto::krb_encrypt_raw_aes(
            &self.session_key,
            KG_USAGE_INITIATOR_SEAL,
            &to_encrypt,
        );

        // RRC = 28 per RFC 4121 §4.2.5
        let rrc = 28usize;
        let rotated = rotate(&cipher_text, rrc + pad);

        // Output: data portion (after rotation), then header + rotated prefix
        let split_point = rotated.len() - (16 + rrc + pad);
        let data_part = &rotated[split_point..];
        let prefix_part = &rotated[..split_point];

        // Final token: header (with RRC=28) + rotated ciphertext
        let mut final_header = header;
        final_header[6..8].copy_from_slice(&(rrc as u16).to_be_bytes());

        let mut token = final_header.to_vec();
        // The ciphertext after rotation: first the tail portion, then head
        let full_rotated = rotate(&cipher_text, rrc + pad);
        token.extend_from_slice(&full_rotated);

        self.send_seq += 1;

        // SASL framing: 4-byte length prefix
        let mut framed = Vec::with_capacity(4 + token.len());
        framed.extend_from_slice(&(token.len() as u32).to_be_bytes());
        framed.extend_from_slice(&token);
        framed
    }

    fn aes_unwrap(&mut self, sasl_data: &[u8]) -> Result<Vec<u8>, String> {
        if sasl_data.len() < 16 {
            return Err("GSSAPI AES token too short".into());
        }
        let header = &sasl_data[..16];
        if header[0] != 0x05 || header[1] != 0x04 {
            return Err(format!("bad GSSAPI wrap TOK_ID: {:02x}{:02x}", header[0], header[1]));
        }

        let ec = u16::from_be_bytes([header[4], header[5]]) as usize;
        let rrc = u16::from_be_bytes([header[6], header[7]]) as usize;
        let rotated = &sasl_data[16..];

        // Unrotate
        let cipher_text = unrotate(rotated, rrc + ec);

        // Decrypt
        let plain = crypto::krb_decrypt_raw_aes(
            &self.session_key,
            KG_USAGE_ACCEPTOR_SEAL,
            &cipher_text,
        )?;

        // Plain = data + padding(EC bytes) + 16-byte header copy
        if plain.len() < ec + 16 {
            return Err("decrypted GSSAPI data too short".into());
        }
        let data_len = plain.len() - ec - 16;
        self.recv_seq += 1;
        Ok(plain[..data_len].to_vec())
    }

    // ── RC4 GSS_Wrap (RFC 4757 §7.3) ───────────────────────────────

    fn rc4_wrap(&mut self, data: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        use md5::Md5;

        let pad = (8 - (data.len() % 8)) & 0x7;
        let mut padded = data.to_vec();
        for _ in 0..pad {
            padded.push(pad as u8);
        }

        // Build header
        let mut header = Vec::new();
        header.extend_from_slice(b"\x02\x01"); // TOK_ID
        header.extend_from_slice(b"\x11\x00"); // SGN_ALG = HMAC
        header.extend_from_slice(b"\x10\x00"); // SEAL_ALG = RC4
        header.extend_from_slice(b"\xFF\xFF"); // Filler

        let seq_bytes = {
            let mut s = Vec::new();
            s.extend_from_slice(&(self.send_seq as u32).to_be_bytes());
            s.extend_from_slice(&[0x00; 4]); // direction = initiator
            s
        };

        let mut confounder = [0u8; 8];
        getrandom::fill(&mut confounder).expect("getrandom");

        // Ksign = HMAC-MD5(key, "signaturekey\0")
        let ksign = {
            let mut mac = Hmac::<Md5>::new_from_slice(&self.session_key.contents).unwrap();
            mac.update(b"signaturekey\0");
            mac.finalize().into_bytes().to_vec()
        };

        // SGN_CKSUM = HMAC-MD5(Ksign, MD5(13 || header[0:8] || confounder || data))
        let sgn_cksum = {
            let id_bytes = 13u32.to_le_bytes();
            let mut md5_input = Vec::new();
            md5_input.extend_from_slice(&id_bytes);
            md5_input.extend_from_slice(&header[..8]);
            md5_input.extend_from_slice(&confounder);
            md5_input.extend_from_slice(&padded);
            let md5_hash = {
                use md5::Digest;
                let mut h = Md5::new();
                h.update(&md5_input);
                h.finalize().to_vec()
            };
            let mut mac = Hmac::<Md5>::new_from_slice(&ksign).unwrap();
            mac.update(&md5_hash);
            mac.finalize().into_bytes()[..8].to_vec()
        };

        // Kcrypt for encryption
        let klocal: Vec<u8> = self.session_key.contents.iter().map(|&b| b ^ 0xf0).collect();
        let kcrypt = {
            let mut mac = Hmac::<Md5>::new_from_slice(&klocal).unwrap();
            mac.update(&0u32.to_le_bytes());
            let k1 = mac.finalize().into_bytes();
            let mut mac2 = Hmac::<Md5>::new_from_slice(&k1).unwrap();
            mac2.update(&(self.send_seq as u32).to_be_bytes());
            mac2.finalize().into_bytes().to_vec()
        };

        // Kseq for sealing SND_SEQ
        let kseq = {
            let mut mac = Hmac::<Md5>::new_from_slice(&self.session_key.contents).unwrap();
            mac.update(&0u32.to_le_bytes());
            let k1 = mac.finalize().into_bytes();
            let mut mac2 = Hmac::<Md5>::new_from_slice(&k1).unwrap();
            mac2.update(&sgn_cksum);
            mac2.finalize().into_bytes().to_vec()
        };

        let encrypted_seq = crate::network::ntlm::rc4_crypt(&kseq, &seq_bytes);
        let rc4_enc = |data: &[u8]| crate::network::ntlm::rc4_crypt(&kcrypt, data);
        let enc_confounder = rc4_enc(&confounder);
        let cipher_text = rc4_enc(&padded);

        // Build final token
        let mut token = Vec::new();
        token.extend_from_slice(&header[..8]);
        token.extend_from_slice(&encrypted_seq);
        token.extend_from_slice(&sgn_cksum);
        token.extend_from_slice(&enc_confounder);

        self.send_seq += 1;

        // SASL: GSS_WRAP_HEADER + token, then ciphertext separately
        let gss_header = b"\x60\x2b\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";
        let mut auth_data = gss_header.to_vec();
        auth_data.extend_from_slice(&token);

        let mut framed = Vec::with_capacity(4 + auth_data.len() + cipher_text.len());
        let total = auth_data.len() + cipher_text.len();
        framed.extend_from_slice(&(total as u32).to_be_bytes());
        framed.extend_from_slice(&auth_data);
        framed.extend_from_slice(&cipher_text);
        framed
    }

    fn rc4_unwrap(&mut self, sasl_data: &[u8]) -> Result<Vec<u8>, String> {
        use hmac::{Hmac, Mac};
        use md5::Md5;

        // Parse: find the GSS_WRAP_HEADER
        let gss_hdr = b"\x60\x2b\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";
        let hdr_len = gss_hdr.len();

        if sasl_data.len() < hdr_len + 32 {
            return Err("RC4 GSSAPI token too short".into());
        }

        // token starts after GSS header: 8 bytes header, 8 encrypted_seq, 8 sgn_cksum, 8 confounder = 32 bytes
        let token_start = if &sasl_data[..hdr_len] == &gss_hdr[..] {
            hdr_len
        } else {
            0
        };

        let wrap = &sasl_data[token_start..token_start + 32];
        let cipher_text = &sasl_data[token_start + 32..];

        let sgn_cksum = &wrap[16..24];
        let enc_confounder = &wrap[24..32];

        // Derive Kcrypt from server seq
        let klocal: Vec<u8> = self.session_key.contents.iter().map(|&b| b ^ 0xf0).collect();

        // For server→client, use the SGN_CKSUM to derive seq, then get seq number
        let kseq = {
            let mut mac = Hmac::<Md5>::new_from_slice(&self.session_key.contents).unwrap();
            mac.update(&0u32.to_le_bytes());
            let k1 = mac.finalize().into_bytes();
            let mut mac2 = Hmac::<Md5>::new_from_slice(&k1).unwrap();
            mac2.update(sgn_cksum);
            mac2.finalize().into_bytes().to_vec()
        };

        let dec_seq = crate::network::ntlm::rc4_crypt(&kseq, &wrap[8..16]);
        let srv_seq = u32::from_be_bytes([dec_seq[0], dec_seq[1], dec_seq[2], dec_seq[3]]);

        let kcrypt = {
            let mut mac = Hmac::<Md5>::new_from_slice(&klocal).unwrap();
            mac.update(&0u32.to_le_bytes());
            let k1 = mac.finalize().into_bytes();
            let mut mac2 = Hmac::<Md5>::new_from_slice(&k1).unwrap();
            mac2.update(&dec_seq[..4]);
            mac2.finalize().into_bytes().to_vec()
        };

        // Decrypt confounder + data in one RC4 stream
        let mut to_decrypt = enc_confounder.to_vec();
        to_decrypt.extend_from_slice(cipher_text);
        let decrypted = crate::network::ntlm::rc4_crypt(&kcrypt, &to_decrypt);

        let plaintext = &decrypted[8..]; // skip confounder

        self.recv_seq += 1;
        Ok(plaintext.to_vec())
    }
}

fn rotate(data: &[u8], num_bytes: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let n = num_bytes % data.len();
    let left = data.len() - n;
    let mut result = Vec::with_capacity(data.len());
    result.extend_from_slice(&data[left..]);
    result.extend_from_slice(&data[..left]);
    result
}

fn unrotate(data: &[u8], num_bytes: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let n = num_bytes % data.len();
    let mut result = Vec::with_capacity(data.len());
    result.extend_from_slice(&data[n..]);
    result.extend_from_slice(&data[..n]);
    result
}
