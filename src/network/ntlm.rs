use hmac::{Hmac, Mac};
use md4::{Digest as Md4Digest, Md4};
use md5::Md5;

type HmacMd5 = Hmac<Md5>;

// ── NTLM Negotiate Flags ────────────────────────────────────────────

pub const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x00000001;
pub const NTLMSSP_NEGOTIATE_OEM: u32 = 0x00000002;
pub const NTLMSSP_REQUEST_TARGET: u32 = 0x00000004;
pub const NTLMSSP_NEGOTIATE_SIGN: u32 = 0x00000010;
pub const NTLMSSP_NEGOTIATE_SEAL: u32 = 0x00000020;
pub const NTLMSSP_NEGOTIATE_NTLM: u32 = 0x00000200;
pub const NTLMSSP_NEGOTIATE_ALWAYS_SIGN: u32 = 0x00008000;
pub const NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x00080000;
pub const NTLMSSP_NEGOTIATE_TARGET_INFO: u32 = 0x00800000;
pub const NTLMSSP_NEGOTIATE_VERSION: u32 = 0x02000000;
pub const NTLMSSP_NEGOTIATE_128: u32 = 0x20000000;
pub const NTLMSSP_NEGOTIATE_KEY_EXCH: u32 = 0x40000000;
pub const NTLMSSP_NEGOTIATE_56: u32 = 0x80000000;

const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";

// ── NTLM Type 1 (Negotiate) ────────────────────────────────────────

pub fn build_negotiate() -> Vec<u8> {
    let flags = NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_NEGOTIATE_SEAL
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_56;

    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(NTLMSSP_SIGNATURE); // Signature
    buf.extend_from_slice(&1u32.to_le_bytes()); // MessageType = Negotiate
    buf.extend_from_slice(&flags.to_le_bytes()); // NegotiateFlags
    // DomainNameFields (Len, MaxLen, Offset) = empty
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    // WorkstationFields = empty
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf
}

// ── NTLM Type 2 (Challenge) parsing ────────────────────────────────

#[derive(Debug)]
pub struct ChallengeMessage {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    pub target_info: Vec<u8>,
}

pub fn parse_challenge(data: &[u8]) -> Result<ChallengeMessage, String> {
    if data.len() < 32 {
        return Err("Challenge message too short".into());
    }
    if &data[0..8] != NTLMSSP_SIGNATURE {
        return Err("Invalid NTLMSSP signature".into());
    }
    let msg_type = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if msg_type != 2 {
        return Err(format!("Expected Type 2, got {}", msg_type));
    }

    // TargetNameFields at offset 12: Len(2), MaxLen(2), Offset(4)
    let flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&data[24..32]);

    // TargetInfoFields at offset 40: Len(2), MaxLen(2), Offset(4)
    let target_info = if data.len() >= 48 {
        let ti_len = u16::from_le_bytes([data[40], data[41]]) as usize;
        let ti_offset = u32::from_le_bytes([data[44], data[45], data[46], data[47]]) as usize;
        if ti_offset + ti_len <= data.len() {
            data[ti_offset..ti_offset + ti_len].to_vec()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(ChallengeMessage {
        flags,
        server_challenge,
        target_info,
    })
}

// ── NTLMv2 computation ─────────────────────────────────────────────

pub fn nt_hash(password: &str) -> Vec<u8> {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let mut hasher = Md4::new();
    hasher.update(&utf16);
    hasher.finalize().to_vec()
}

fn ntowfv2(password: &str, user: &str, domain: &str) -> Vec<u8> {
    let hash = nt_hash(password);
    ntowfv2_from_hash(&hash, user, domain)
}

fn ntowfv2_from_hash(nt_hash: &[u8], user: &str, domain: &str) -> Vec<u8> {
    let concat = format!("{}{}", user.to_uppercase(), domain);
    let utf16: Vec<u8> = concat.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let mut mac = HmacMd5::new_from_slice(nt_hash).unwrap();
    mac.update(&utf16);
    mac.finalize().into_bytes().to_vec()
}

fn compute_ntlmv2_response(
    response_key: &[u8],
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    timestamp: u64,
    target_info: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    // Build the NTLMv2 client blob
    let mut blob = Vec::new();
    blob.extend_from_slice(&0x0101u16.to_be_bytes()); // RespType + HiRespType
    blob.extend_from_slice(&[0u8; 6]); // Reserved
    blob.extend_from_slice(&timestamp.to_le_bytes()); // TimeStamp
    blob.extend_from_slice(client_challenge); // ChallengeFromClient
    blob.extend_from_slice(&[0u8; 4]); // Reserved
    blob.extend_from_slice(target_info); // AvPairs
    blob.extend_from_slice(&[0u8; 4]); // End padding

    // NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || blob)
    let mut mac = HmacMd5::new_from_slice(response_key).unwrap();
    mac.update(server_challenge);
    mac.update(&blob);
    let nt_proof_str = mac.finalize().into_bytes().to_vec();

    // NtChallengeResponse = NTProofStr || blob
    let mut nt_response = nt_proof_str.clone();
    nt_response.extend_from_slice(&blob);

    // LmChallengeResponse = HMAC_MD5(ResponseKeyNT, ServerChallenge || ClientChallenge) || ClientChallenge
    let mut mac2 = HmacMd5::new_from_slice(response_key).unwrap();
    mac2.update(server_challenge);
    mac2.update(client_challenge);
    let lm_response_hash = mac2.finalize().into_bytes().to_vec();
    let mut lm_response = lm_response_hash;
    lm_response.extend_from_slice(client_challenge);

    // SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
    // (returned as part of nt_proof_str for the caller to derive)

    (nt_response, lm_response)
}

fn compute_session_base_key(response_key: &[u8], nt_proof_str: &[u8]) -> Vec<u8> {
    let mut mac = HmacMd5::new_from_slice(response_key).unwrap();
    mac.update(nt_proof_str);
    mac.finalize().into_bytes().to_vec()
}

// ── NTLM Type 3 (Authenticate) ─────────────────────────────────────

pub struct AuthenticateResult {
    pub message: Vec<u8>,
    pub session_base_key: Vec<u8>,
    pub exported_session_key: Vec<u8>,
}

pub fn build_authenticate(
    challenge: &ChallengeMessage,
    username: &str,
    password: &str,
    domain: &str,
    nt_hash_opt: Option<&[u8]>,
) -> AuthenticateResult {
    let response_key = match nt_hash_opt {
        Some(hash) => ntowfv2_from_hash(hash, username, domain),
        None => ntowfv2(password, username, domain),
    };

    let mut client_challenge = [0u8; 8];
    getrandom::fill(&mut client_challenge).expect("getrandom fill");

    // Windows FILETIME: 100ns intervals since 1601-01-01
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let timestamp = now / 100 + 116_444_736_000_000_000;

    let (nt_response, lm_response) = compute_ntlmv2_response(
        &response_key,
        &challenge.server_challenge,
        &client_challenge,
        timestamp,
        &challenge.target_info,
    );

    // Extract NTProofStr (first 16 bytes of nt_response)
    let nt_proof_str = &nt_response[..16];
    let session_base_key = compute_session_base_key(&response_key, nt_proof_str);

    let mut exported_session_key = [0u8; 16];
    getrandom::fill(&mut exported_session_key).expect("getrandom fill");

    let encrypted_random_session_key = rc4_crypt(&session_base_key, &exported_session_key);

    // Build fields as UTF-16LE
    let domain_bytes: Vec<u8> = domain.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let user_bytes: Vec<u8> = username.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let workstation_bytes: Vec<u8> = b"RUSTYAD".iter().flat_map(|&c| [c, 0]).collect();

    let flags = NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_NEGOTIATE_SEAL
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_56;

    // Payload starts after the fixed header (88 bytes)
    let header_len = 88u32;
    let mut offset = header_len;

    let lm_offset = offset;
    offset += lm_response.len() as u32;
    let nt_offset = offset;
    offset += nt_response.len() as u32;
    let domain_offset = offset;
    offset += domain_bytes.len() as u32;
    let user_offset = offset;
    offset += user_bytes.len() as u32;
    let ws_offset = offset;
    offset += workstation_bytes.len() as u32;
    let esk_offset = offset;

    let mut msg = Vec::with_capacity(offset as usize + encrypted_random_session_key.len());
    msg.extend_from_slice(NTLMSSP_SIGNATURE); // 0: Signature
    msg.extend_from_slice(&3u32.to_le_bytes()); // 8: MessageType
    // 12: LmChallengeResponseFields
    msg.extend_from_slice(&(lm_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(lm_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&lm_offset.to_le_bytes());
    // 20: NtChallengeResponseFields
    msg.extend_from_slice(&(nt_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(nt_response.len() as u16).to_le_bytes());
    msg.extend_from_slice(&nt_offset.to_le_bytes());
    // 28: DomainNameFields
    msg.extend_from_slice(&(domain_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(domain_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&domain_offset.to_le_bytes());
    // 36: UserNameFields
    msg.extend_from_slice(&(user_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(user_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&user_offset.to_le_bytes());
    // 44: WorkstationFields
    msg.extend_from_slice(&(workstation_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(workstation_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&ws_offset.to_le_bytes());
    // 52: EncryptedRandomSessionKeyFields
    msg.extend_from_slice(&(encrypted_random_session_key.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(encrypted_random_session_key.len() as u16).to_le_bytes());
    msg.extend_from_slice(&esk_offset.to_le_bytes());
    // 60: NegotiateFlags
    msg.extend_from_slice(&flags.to_le_bytes());
    // 64: Version (8 bytes — Windows 10 version)
    msg.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
    // 72: MIC (16 bytes, zeroed — not used without MIC computation)
    msg.extend_from_slice(&[0u8; 16]);
    // 88: Payload
    msg.extend_from_slice(&lm_response);
    msg.extend_from_slice(&nt_response);
    msg.extend_from_slice(&domain_bytes);
    msg.extend_from_slice(&user_bytes);
    msg.extend_from_slice(&workstation_bytes);
    msg.extend_from_slice(&encrypted_random_session_key);

    AuthenticateResult {
        message: msg,
        session_base_key: session_base_key.to_vec(),
        exported_session_key: exported_session_key.to_vec(),
    }
}

// ── RC4 encryption (for key exchange) ───────────────────────────────

pub fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }

    let mut i: u8 = 0;
    let mut j: u8 = 0;
    data.iter()
        .map(|&b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

// ── SPNEGO wrapping (GSS-SPNEGO) ────────────────────────────────────

const SPNEGO_OID: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const NTLM_OID: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

fn asn1_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn asn1_wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut buf = vec![tag];
    buf.extend_from_slice(&asn1_length(contents.len()));
    buf.extend_from_slice(contents);
    buf
}

/// Wrap an NTLM Negotiate message in SPNEGO NegTokenInit for GSS-SPNEGO SASL.
pub fn spnego_wrap_negotiate(ntlm_negotiate: &[u8]) -> Vec<u8> {
    // mechTypes: SEQUENCE { OID(NTLM) }
    let mech_types = asn1_wrap(0x30, NTLM_OID);
    // [0] mechTypes
    let mech_types_ctx = asn1_wrap(0xa0, &mech_types);
    // [2] mechToken = OCTET STRING { ntlm_negotiate }
    let mech_token_os = asn1_wrap(0x04, ntlm_negotiate);
    let mech_token_ctx = asn1_wrap(0xa2, &mech_token_os);
    // NegTokenInit = SEQUENCE { mechTypes, mechToken }
    let mut neg_token_init_inner = Vec::new();
    neg_token_init_inner.extend_from_slice(&mech_types_ctx);
    neg_token_init_inner.extend_from_slice(&mech_token_ctx);
    let neg_token_init = asn1_wrap(0x30, &neg_token_init_inner);
    // [0] NegTokenInit (context tag)
    let neg_token_init_wrapped = asn1_wrap(0xa0, &neg_token_init);

    // APPLICATION [0] { OID(SPNEGO), [0] NegTokenInit }
    let mut app0_inner = Vec::new();
    app0_inner.extend_from_slice(SPNEGO_OID);
    app0_inner.extend_from_slice(&neg_token_init_wrapped);
    asn1_wrap(0x60, &app0_inner)
}

/// Wrap an NTLM Authenticate message in SPNEGO NegTokenResp.
pub fn spnego_wrap_authenticate(ntlm_authenticate: &[u8]) -> Vec<u8> {
    // [2] responseToken = OCTET STRING { ntlm_authenticate }
    let response_token_os = asn1_wrap(0x04, ntlm_authenticate);
    let response_token_ctx = asn1_wrap(0xa2, &response_token_os);
    // NegTokenResp = SEQUENCE { [2] responseToken }
    let neg_token_resp = asn1_wrap(0x30, &response_token_ctx);
    // [1] NegTokenResp
    asn1_wrap(0xa1, &neg_token_resp)
}

/// Extract the NTLM message from a SPNEGO NegTokenResp (server's challenge).
pub fn spnego_unwrap_response(data: &[u8]) -> Result<Vec<u8>, String> {
    // Walk the ASN.1 to find the responseToken ([2] OCTET STRING) containing the NTLM message.
    // The structure is: [1] SEQUENCE { [0]? negState, [1]? supportedMech, [2] responseToken }
    let mut pos = 0;
    // Skip the outer [1] tag
    if pos >= data.len() {
        return Err("Empty SPNEGO response".into());
    }
    if data[pos] == 0xa1 {
        pos += 1;
        let (len, consumed) = read_asn1_length(&data[pos..])?;
        pos += consumed;
        let _ = len; // we process the inner content
    }
    // Now inside the SEQUENCE
    if pos >= data.len() || data[pos] != 0x30 {
        return Err("Expected SEQUENCE in NegTokenResp".into());
    }
    pos += 1;
    let (seq_len, consumed) = read_asn1_length(&data[pos..])?;
    pos += consumed;
    let seq_end = pos + seq_len;

    while pos < seq_end {
        let tag = data[pos];
        pos += 1;
        let (field_len, consumed) = read_asn1_length(&data[pos..])?;
        pos += consumed;
        let field_end = pos + field_len;

        if tag == 0xa2 {
            // responseToken — contains an OCTET STRING with the NTLM message
            if pos < field_end && data[pos] == 0x04 {
                pos += 1;
                let (os_len, consumed) = read_asn1_length(&data[pos..])?;
                pos += consumed;
                return Ok(data[pos..pos + os_len].to_vec());
            }
            return Err("Expected OCTET STRING in responseToken".into());
        }
        pos = field_end;
    }

    Err("No responseToken found in SPNEGO NegTokenResp".into())
}

fn read_asn1_length(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("Unexpected end of ASN.1 data".into());
    }
    if data[0] < 0x80 {
        Ok((data[0] as usize, 1))
    } else {
        let num_bytes = (data[0] & 0x7f) as usize;
        if num_bytes == 0 || data.len() < 1 + num_bytes {
            return Err("Invalid ASN.1 length".into());
        }
        let mut len = 0usize;
        for i in 0..num_bytes {
            len = (len << 8) | data[1 + i] as usize;
        }
        Ok((len, 1 + num_bytes))
    }
}

// ── NTLM Session Security (signing + sealing) ──────────────────────

pub struct NtlmSessionSecurity {
    pub client_signing_key: Vec<u8>,
    pub server_signing_key: Vec<u8>,
    pub client_sealing_key: Vec<u8>,
    pub server_sealing_key: Vec<u8>,
    pub client_seal_state: Rc4State,
    pub server_seal_state: Rc4State,
    pub seq_num: u32,
}

pub struct Rc4State {
    s: Vec<u8>,
    i: u8,
    j: u8,
}

impl Rc4State {
    pub fn new(key: &[u8]) -> Self {
        let mut s: Vec<u8> = (0..=255).collect();
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    pub fn process(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|&b| {
                self.i = self.i.wrapping_add(1);
                self.j = self.j.wrapping_add(self.s[self.i as usize]);
                self.s.swap(self.i as usize, self.j as usize);
                b ^ self.s[self.s[self.i as usize].wrapping_add(self.s[self.j as usize]) as usize]
            })
            .collect()
    }
}

impl NtlmSessionSecurity {
    pub fn new(exported_session_key: &[u8]) -> Self {
        use md5::Digest;

        // SignKey = MD5(ExportedSessionKey || "session key to client-to-server signing key magic constant\0")
        let client_signing_key = {
            let mut h = Md5::new();
            h.update(exported_session_key);
            h.update(b"session key to client-to-server signing key magic constant\0");
            h.finalize().to_vec()
        };
        let server_signing_key = {
            let mut h = Md5::new();
            h.update(exported_session_key);
            h.update(b"session key to server-to-client signing key magic constant\0");
            h.finalize().to_vec()
        };
        // SealKey = MD5(ExportedSessionKey || "session key to client-to-server sealing key magic constant\0")
        let client_sealing_key = {
            let mut h = Md5::new();
            h.update(exported_session_key);
            h.update(b"session key to client-to-server sealing key magic constant\0");
            h.finalize().to_vec()
        };
        let server_sealing_key = {
            let mut h = Md5::new();
            h.update(exported_session_key);
            h.update(b"session key to server-to-client sealing key magic constant\0");
            h.finalize().to_vec()
        };

        let client_seal_state = Rc4State::new(&client_sealing_key);
        let server_seal_state = Rc4State::new(&server_sealing_key);

        Self {
            client_signing_key,
            server_signing_key,
            client_sealing_key,
            server_sealing_key,
            client_seal_state,
            server_seal_state,
            seq_num: 0,
        }
    }

    /// Seal (encrypt + sign) per MS-NLMP SEAL function.
    /// RC4 stream order: message first, then HMAC checksum (continuous state).
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let seq_num = self.seq_num;
        self.seq_num += 1;

        // 1. RC4 encrypt message first
        let sealed = self.client_seal_state.process(plaintext);

        // 2. HMAC-MD5(SigningKey, SeqNum || Message)
        let mut mac = HmacMd5::new_from_slice(&self.client_signing_key).unwrap();
        mac.update(&seq_num.to_le_bytes());
        mac.update(plaintext);
        let hmac_result = mac.finalize().into_bytes();

        // 3. RC4 encrypt first 8 bytes of HMAC (same stream, after message)
        let encrypted_checksum = self.client_seal_state.process(&hmac_result[..8]);

        let mut result = Vec::with_capacity(16 + sealed.len());
        result.extend_from_slice(&1u32.to_le_bytes()); // Version
        result.extend_from_slice(&encrypted_checksum);  // 8 bytes
        result.extend_from_slice(&seq_num.to_le_bytes()); // 4 bytes
        result.extend_from_slice(&sealed);
        result
    }

    /// Unseal: same RC4 stream order as seal — message first, then checksum.
    pub fn unseal(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < 16 {
            return Err("Sealed message too short".into());
        }
        let sig = &data[..16];
        let sealed = &data[16..];
        let seq_num = u32::from_le_bytes([sig[12], sig[13], sig[14], sig[15]]);

        // 1. RC4 decrypt message first (consumes stream bytes for message)
        let plaintext = self.server_seal_state.process(sealed);

        // 2. Compute expected HMAC-MD5(SigningKey, SeqNum || PlaintextMessage)
        let mut mac = HmacMd5::new_from_slice(&self.server_signing_key).unwrap();
        mac.update(&seq_num.to_le_bytes());
        mac.update(&plaintext);
        let hmac_result = mac.finalize().into_bytes();

        // 3. RC4 encrypt first 8 bytes of expected HMAC (same stream, after message)
        let expected_checksum = self.server_seal_state.process(&hmac_result[..8]);

        if sig[4..12] != expected_checksum[..] {
            return Err("NTLM signature verification failed".into());
        }

        Ok(plaintext)
    }
}
