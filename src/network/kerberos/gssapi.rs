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
        // Microsoft's AES CFX implementation uses EC=0 (no filler) and relies
        // on AES-CTS handling arbitrary plaintext lengths; it rotates by RRC
        // only. Padding to blocksize + rotating by RRC+EC (as kerbad does) is
        // never exercised against AD and the DC cannot un-rotate it.
        let ec = 0usize;

        // Build wrap token header (16 bytes)
        let mut header = [0u8; 16];
        header[0] = 0x05; // TOK_ID
        header[1] = 0x04;
        header[2] = 0x02; // Flags: Sealed (no AcceptorSubkey; AD asserts none)
        header[3] = 0xFF; // Filler
        header[4..6].copy_from_slice(&(ec as u16).to_be_bytes()); // EC = 0
        header[6..8].copy_from_slice(&0u16.to_be_bytes()); // RRC (0 before encryption)
        header[8..16].copy_from_slice(&self.send_seq.to_be_bytes()); // SND_SEQ

        // Encrypt: plaintext = data + header (no filler). Simplified profile
        // adds the 16-byte confounder and 12-byte HMAC.
        let mut to_encrypt = data.to_vec();
        to_encrypt.extend_from_slice(&header);

        let cipher_text = crypto::krb_encrypt(
            &self.session_key,
            KG_USAGE_INITIATOR_SEAL,
            &to_encrypt,
        );

        // RRC = 28 per RFC 4121 §4.2.5 (16 confounder + 12 HMAC). With EC=0,
        // rotate right by RRC.
        let rrc = 28usize;
        let rotated = rotate(&cipher_text, rrc + ec);

        // Final token: header (with RRC) + rotated ciphertext
        let mut final_header = header;
        final_header[6..8].copy_from_slice(&(rrc as u16).to_be_bytes());

        let mut token = final_header.to_vec();
        token.extend_from_slice(&rotated);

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

        // Unrotate by RRC + EC per RFC 4121
        let cipher_text = unrotate(rotated, rrc + ec);

        // Decrypt using simplified profile (confounder + HMAC)
        let plain = crypto::krb_decrypt(
            &self.session_key,
            KG_USAGE_ACCEPTOR_SEAL,
            &cipher_text,
        )?;

        // Plain = data + padding(EC bytes) + 16-byte header copy
        if plain.len() < ec + 16 {
            return Err(format!("decrypted GSSAPI data too short: {} < {}", plain.len(), ec + 16));
        }
        let data_len = plain.len() - ec - 16;
        tracing::debug!("GSSAPI unwrap: plain={} bytes, ec={}, data_len={}, first 16: {}, ALL: {}",
                        plain.len(), ec, data_len,
                        hex::encode(&plain[..std::cmp::min(16, plain.len())]),
                        hex::encode(&plain[..data_len]));
        self.recv_seq += 1;
        Ok(plain[..data_len].to_vec())
    }

    // ── RC4 GSS_Wrap (RFC 4757 §7.3) ───────────────────────────────
    // Ported byte-for-byte from badauth GSSAPI_RC4.GSS_Wrap.
    // Microsoft AD's LDAP SASL GSSAPI sealing uses RC4-HMAC regardless of
    // the Kerberos ticket enctype, so the session key must be etype 23.

    fn rc4_wrap(&mut self, data: &[u8]) -> Vec<u8> {
        let mut confounder = [0u8; 8];
        getrandom::fill(&mut confounder).expect("getrandom");
        let seq_num = self.send_seq as u32;
        let out = rc4_wrap_with_confounder(&self.session_key.contents, seq_num, data, &confounder);
        self.send_seq += 1;
        out
    }

    fn rc4_unwrap(&mut self, sasl_data: &[u8]) -> Result<Vec<u8>, String> {
        // Parse the mechanism-independent token: 60 <len> <OID> <payload>
        let payload = parse_mech_token(sasl_data)?;
        if payload.len() < 32 + 1 {
            return Err(format!("RC4 GSSAPI token too short: {}", payload.len()));
        }

        let token = &payload[..32];
        let cipher_text = &payload[32..];

        // token = header8(8) + SND_SEQ(8) + SGN_CKSUM(8) + Confounder(8)
        let enc_snd_seq = &token[8..16];
        let sgn_cksum = &token[16..24];
        let enc_confounder = &token[24..32];

        let klocal: Vec<u8> = self.session_key.contents.iter().map(|&b| b ^ 0xf0).collect();

        // Kseq = HMAC-MD5(HMAC-MD5(key, 0_LE), sgn_cksum); decrypt SND_SEQ
        let kseq = {
            let k1 = hmac_md5(&self.session_key.contents, &0u32.to_le_bytes());
            hmac_md5(&k1, sgn_cksum)
        };
        let dec_seq = crate::network::ntlm::rc4_crypt(&kseq, enc_snd_seq);

        // Kcrypt = HMAC-MD5(HMAC-MD5(klocal, 0_LE), dec_seq[:4])
        let kcrypt = {
            let k1 = hmac_md5(&klocal, &0u32.to_le_bytes());
            hmac_md5(&k1, &dec_seq[..4])
        };

        // Decrypt confounder || data as ONE continuous RC4 stream
        let mut to_decrypt = enc_confounder.to_vec();
        to_decrypt.extend_from_slice(cipher_text);
        let decrypted = crate::network::ntlm::rc4_crypt(&kcrypt, &to_decrypt);
        let dec_confounder = &decrypted[..8];
        let dec_data = &decrypted[8..];

        // Verify checksum: HMAC-MD5(Ksign, MD5(13_LE || header8 || dec_confounder || dec_data))[:8]
        let ksign = hmac_md5(&self.session_key.contents, b"signaturekey\0");
        let calc_cksum = {
            let mut md5_input = Vec::new();
            md5_input.extend_from_slice(&13u32.to_le_bytes());
            md5_input.extend_from_slice(&token[..8]);
            md5_input.extend_from_slice(dec_confounder);
            md5_input.extend_from_slice(dec_data);
            let md5_hash = md5_digest(&md5_input);
            hmac_md5(&ksign, &md5_hash)[..8].to_vec()
        };
        if calc_cksum != sgn_cksum {
            return Err("RC4 GSSAPI integrity check failed".into());
        }

        self.recv_seq += 1;
        // Strip the single 0x01 pad byte
        Ok(dec_data[..dec_data.len() - 1].to_vec())
    }
}

fn rc4_wrap_with_confounder(
    session_key: &[u8],
    seq_num: u32,
    data: &[u8],
    confounder: &[u8; 8],
) -> Vec<u8> {
    // Padding: append a single 0x01 byte (badauth behavior).
    let mut padded = data.to_vec();
    padded.push(0x01);

    // Header8: TOK_ID(02 01) SGN_ALG(11 00) SEAL_ALG(10 00) Filler(FF FF)
    let header8: [u8; 8] = [0x02, 0x01, 0x11, 0x00, 0x10, 0x00, 0xFF, 0xFF];

    // SND_SEQ (plaintext): seq(4 BE) + direction (4 bytes 0x00 for initiator)
    let mut snd_seq = Vec::with_capacity(8);
    snd_seq.extend_from_slice(&seq_num.to_be_bytes());
    snd_seq.extend_from_slice(&[0x00; 4]);

    // Ksign = HMAC-MD5(key, "signaturekey\0")
    let ksign = hmac_md5(session_key, b"signaturekey\0");

    // Sgn_Cksum = HMAC-MD5(Ksign, MD5(13_LE || header8 || confounder || padded))[:8]
    let sgn_cksum = {
        let mut md5_input = Vec::new();
        md5_input.extend_from_slice(&13u32.to_le_bytes());
        md5_input.extend_from_slice(&header8);
        md5_input.extend_from_slice(confounder);
        md5_input.extend_from_slice(&padded);
        let md5_hash = md5_digest(&md5_input);
        hmac_md5(&ksign, &md5_hash)[..8].to_vec()
    };

    // klocal = key XOR 0xf0
    let klocal: Vec<u8> = session_key.iter().map(|&b| b ^ 0xf0).collect();

    // Kcrypt = HMAC-MD5(HMAC-MD5(klocal, 0_LE), seq_num_BE)
    let kcrypt = {
        let k1 = hmac_md5(&klocal, &0u32.to_le_bytes());
        hmac_md5(&k1, &seq_num.to_be_bytes())
    };

    // Kseq = HMAC-MD5(HMAC-MD5(key, 0_LE), sgn_cksum)
    let kseq = {
        let k1 = hmac_md5(session_key, &0u32.to_le_bytes());
        hmac_md5(&k1, &sgn_cksum)
    };

    // Encrypt SND_SEQ with Kseq (its own RC4 stream)
    let enc_seq = crate::network::ntlm::rc4_crypt(&kseq, &snd_seq);

    // Encrypt confounder || padded with Kcrypt as ONE continuous RC4 stream
    let mut conf_and_data = confounder.to_vec();
    conf_and_data.extend_from_slice(&padded);
    let enc_conf_data = crate::network::ntlm::rc4_crypt(&kcrypt, &conf_and_data);
    let enc_confounder = &enc_conf_data[..8];
    let cipher_text = &enc_conf_data[8..];

    // token (32 bytes) = header8 + SND_SEQ(enc) + SGN_CKSUM + Confounder(enc)
    let mut token = Vec::with_capacity(32);
    token.extend_from_slice(&header8);
    token.extend_from_slice(&enc_seq);
    token.extend_from_slice(&sgn_cksum);
    token.extend_from_slice(enc_confounder);

    // Mechanism-independent token: 60 <len> <KRB5 OID> <token || cipher_text>
    let oid: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    let mut inner = Vec::with_capacity(oid.len() + token.len() + cipher_text.len());
    inner.extend_from_slice(&oid);
    inner.extend_from_slice(&token);
    inner.extend_from_slice(cipher_text);

    let mut mech = vec![0x60];
    mech.extend_from_slice(&encode_der_length(inner.len()));
    mech.extend_from_slice(&inner);

    // SASL framing: 4-byte big-endian length prefix
    let mut framed = Vec::with_capacity(4 + mech.len());
    framed.extend_from_slice(&(mech.len() as u32).to_be_bytes());
    framed.extend_from_slice(&mech);
    framed
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use md5::Md5;
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn md5_digest(data: &[u8]) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(data);
    h.finalize().to_vec()
}

fn encode_der_length(len: usize) -> Vec<u8> {
    if len <= 127 {
        vec![len as u8]
    } else {
        let mut lb = Vec::new();
        let mut n = len;
        while n > 0 {
            lb.insert(0, (n & 0xff) as u8);
            n >>= 8;
        }
        let mut out = vec![0x80 | lb.len() as u8];
        out.extend_from_slice(&lb);
        out
    }
}

/// Parse a mechanism-independent token (60 <len> <OID> <payload>) and return the
/// payload after the KRB5 OID. If the input is not so wrapped, returns it as-is.
fn parse_mech_token(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data[0] != 0x60 {
        return Ok(data.to_vec());
    }
    let mut pos = 1;
    let (_len, consumed) = decode_der_length(&data[pos..])?;
    pos += consumed;
    // Expect KRB5 OID: 06 09 2a 86 48 86 f7 12 01 02 02
    let oid: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    if data.len() < pos + oid.len() || data[pos..pos + oid.len()] != oid {
        return Err("mech token: missing/wrong KRB5 OID".into());
    }
    pos += oid.len();
    Ok(data[pos..].to_vec())
}

fn decode_der_length(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("der length: empty".into());
    }
    let first = data[0];
    if first <= 127 {
        Ok((first as usize, 1))
    } else {
        let n = (first & 0x7f) as usize;
        if data.len() < 1 + n {
            return Err("der length: truncated".into());
        }
        let mut len = 0usize;
        for &b in &data[1..1 + n] {
            len = (len << 8) | b as usize;
        }
        Ok((len, 1 + n))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rc4_wrap_matches_badauth() {
        // Reference vector generated from badauth GSSAPI_RC4.GSS_Wrap
        // key=0123456789abcdef0123456789abcdef, confounder=0xAA*8, seq=0, data="Hello World 1234"
        let key = hex::decode("0123456789abcdef0123456789abcdef").unwrap();
        let confounder = [0xAAu8; 8];
        let data = b"Hello World 1234";
        let expected = "603c06092a864886f712010202020111001000ffff4d02df49d22d387c9e1b2399f9a9fa46f5cbb0239d2872426b121089d982d8a41bbb321d5c1cb7747a";
        let out = rc4_wrap_with_confounder(&key, 0, data, &confounder);
        // Strip the 4-byte SASL length prefix for comparison
        assert_eq!(hex::encode(&out[4..]), expected);
    }

    #[test]
    fn test_rc4_wrap_unwrap_roundtrip() {
        let key = crate::network::kerberos::crypto::Key::new(
            crate::network::kerberos::crypto::ETYPE_RC4_HMAC,
            hex::decode("0123456789abcdef0123456789abcdef").unwrap(),
        );
        let mut sess = GssapiSession::new(key, 0);
        let plaintext = b"test LDAP search request payload";
        let wrapped = sess.wrap(plaintext);
        // Feed back through unwrap (strip 4-byte SASL len prefix)
        let unwrapped = sess.unwrap(&wrapped[4..]).unwrap();
        assert_eq!(&unwrapped, plaintext);
    }
}
