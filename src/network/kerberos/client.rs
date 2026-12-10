//! Kerberos client: AS-REQ (password → TGT), TGS-REQ, AP-REQ.
//! Uses picky-krb for ASN.1, our own crypto module for encryption.

use picky_asn1::bit_string::BitString;
use picky_asn1::date::Date;
use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5,
    ExplicitContextTag7, ExplicitContextTag8, ExplicitContextTag11, GeneralStringAsn1, IntegerAsn1, OctetStringAsn1,
    Optional,
};
use picky_krb::constants::key_usages::{
    AS_REP_ENC, TGS_REP_ENC_SESSION_KEY, TGS_REQ_PA_DATA_AP_REQ_AUTHENTICATOR,
};
use picky_krb::constants::types::{
    AP_REQ_MSG_TYPE, AS_REQ_MSG_TYPE, NT_PRINCIPAL, NT_SRV_INST, TGS_REQ_MSG_TYPE,
};
use picky_krb::data_types::{
    Authenticator, AuthenticatorInner, Checksum, EncryptedData, KerberosTime,
    PaData, PrincipalName, Ticket,
};
use picky_krb::messages::{
    ApReq, ApReqInner, AsRep, AsReq, EncAsRepPart, EncTgsRepPart, KdcReq, KdcReqBody, KrbError,
    TgsRep, TgsReq,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, trace};

use super::crypto::{self, Key};

const PA_ENC_TIMESTAMP: u8 = 2;
const PA_TGS_REQ: u8 = 1;

// ── ASN.1 helpers ───────────────────────────────────────────────────

fn krb_string(s: &str) -> Result<GeneralStringAsn1, String> {
    let ia5 = Ia5String::from_string(s.to_owned())
        .map_err(|_| format!("non-IA5 Kerberos string: {:?}", s))?;
    Ok(GeneralStringAsn1::from(ia5))
}

fn principal_name(name_type: u8, parts: &[&str]) -> Result<PrincipalName, String> {
    let strings = parts
        .iter()
        .map(|p| krb_string(p))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PrincipalName {
        name_type: ExplicitContextTag0::from(IntegerAsn1(vec![name_type])),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(strings)),
    })
}

fn now_kerberos_time() -> KerberosTime {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    KerberosTime::from(
        Date::new(y, m, d, (tod / 3600) as u8, ((tod % 3600) / 60) as u8, (tod % 60) as u8)
            .unwrap(),
    )
}

fn far_future_time() -> KerberosTime {
    KerberosTime::from(Date::new(2037, 9, 13, 2, 48, 5).unwrap())
}

fn civil_from_days(z: i64) -> (u16, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + i64::from(m <= 2)) as u16, m as u8, d as u8)
}

fn random_nonce() -> IntegerAsn1 {
    let mut n = [0u8; 4];
    getrandom::fill(&mut n).expect("getrandom");
    n[0] &= 0x7f; // keep positive
    IntegerAsn1(n.to_vec())
}

fn encrypted_data(etype: i32, cipher: Vec<u8>) -> EncryptedData {
    let etype_bytes = if etype < 0 {
        // Negative etypes need sign extension
        let v = (etype as i32).to_be_bytes();
        v.to_vec()
    } else if etype > 127 {
        vec![(etype >> 8) as u8, etype as u8]
    } else {
        vec![etype as u8]
    };
    EncryptedData {
        etype: ExplicitContextTag0::from(IntegerAsn1(etype_bytes)),
        kvno: Optional::from(None),
        cipher: ExplicitContextTag2::from(OctetStringAsn1(cipher)),
    }
}

// ── KDC network exchange (TCP/88) ───────────────────────────────────

/// Public entry point for other modules (e.g. pkinit).
pub async fn kdc_exchange_pub(kdc: &str, port: u16, request: &[u8]) -> Result<Vec<u8>, String> {
    kdc_exchange(kdc, port, request).await
}

/// Public wrapper to build a PrincipalName from other modules.
pub fn principal_name_pub(name_type: u8, parts: &[&str]) -> Result<PrincipalName, String> {
    principal_name(name_type, parts)
}

async fn kdc_exchange(kdc: &str, port: u16, request: &[u8]) -> Result<Vec<u8>, String> {
    let addr = format!("{}:{}", kdc, port);
    trace!("KDC connect {}, sending {} bytes", addr, request.len());
    let mut stream = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("KDC connect failed: {}", e))?;

    // TCP framing: 4-byte big-endian length prefix
    let mut framed = Vec::with_capacity(request.len() + 4);
    framed.extend_from_slice(&(request.len() as u32).to_be_bytes());
    framed.extend_from_slice(request);
    stream
        .write_all(&framed)
        .await
        .map_err(|e| format!("KDC write: {}", e))?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("KDC read len: {}", e))?;
    let n = u32::from_be_bytes(len_buf) as usize;
    debug!("KDC raw length bytes: {:02x}{:02x}{:02x}{:02x} = {}", len_buf[0], len_buf[1], len_buf[2], len_buf[3], n);
    if n == 0 || n > 4 * 1024 * 1024 {
        // Check if the first bytes are actually an ASN.1 APPLICATION tag (no TCP framing)
        if len_buf[0] == 0x7e || len_buf[0] == 0x6b {
            debug!("KDC responded without TCP length framing (raw ASN.1), first byte: 0x{:02x}", len_buf[0]);
            // Read the rest by peeking at the ASN.1 length
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.map_err(|e| format!("KDC read rest: {}", e))?;
            let mut full = Vec::with_capacity(4 + rest.len());
            full.extend_from_slice(&len_buf);
            full.extend(rest);
            return Ok(full);
        }
        return Err(format!("implausible KDC response length {}", n));
    }
    let mut buf = vec![0u8; n];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("KDC read body: {}", e))?;
    trace!("KDC response: {} bytes", n);
    Ok(buf)
}

fn parse_krb_error(resp: &[u8]) -> String {
    match picky_asn1_der::from_bytes::<KrbError>(resp) {
        Ok(err) => {
            let code = err.0.error_code.0;
            format!("KDC error {}", code)
        }
        Err(e) => format!("response decode error: {}", e),
    }
}

// ── Ticket structures ───────────────────────────────────────────────

pub struct Tgt {
    pub ticket: Ticket,
    pub session_key: Key,
    pub cname: PrincipalName,
    pub crealm: String,
}

pub struct ServiceTicket {
    pub ticket: Ticket,
    pub session_key: Key,
    pub crealm: String,
    pub cname: PrincipalName,
}

// ── AS-REQ: password → TGT ─────────────────────────────────────────

pub async fn get_tgt_password(
    username: &str,
    password: &str,
    domain: &str,
    kdc: &str,
) -> Result<Tgt, String> {
    let realm = domain.to_uppercase();
    debug!("AS-REQ for {}@{} via {}", username, realm, kdc);

    let etypes = [crypto::ETYPE_AES256_CTS, crypto::ETYPE_AES128_CTS, crypto::ETYPE_RC4_HMAC];
    let cname = principal_name(NT_PRINCIPAL, &[username])?;
    let sname = principal_name(NT_SRV_INST, &["krbtgt", &realm])?;

    // Step 1: Send AS-REQ without pre-auth to get PA-ETYPE-INFO2 with salt
    let (server_etype, server_salt) = {
        let etype_asn1: Vec<IntegerAsn1> = etypes.iter().map(|&e| IntegerAsn1(vec![e as u8])).collect();
        let body = build_kdc_req_body(&cname, &sname, &realm, &etype_asn1)?;
        let as_req = AsReq::from(KdcReq {
            pvno: ExplicitContextTag1::from(IntegerAsn1(vec![5])),
            msg_type: ExplicitContextTag2::from(IntegerAsn1(vec![AS_REQ_MSG_TYPE])),
            padata: Optional::from(None),
            req_body: ExplicitContextTag4::from(body),
        });
        let raw = picky_asn1_der::to_vec(&as_req).map_err(|e| format!("AS-REQ encode: {}", e))?;
        let resp = kdc_exchange(kdc, 88, &raw).await?;

        // Should get KDC_ERR_PREAUTH_REQUIRED (25) with PA-ETYPE-INFO2
        match picky_asn1_der::from_bytes::<KrbError>(&resp) {
            Ok(err) => {
                let code = err.0.error_code.0;
                if code != 25 {
                    return Err(format!("AS-REQ step 1: KDC error {} (expected 25 PREAUTH_REQUIRED)", code));
                }
                // Parse e-data for PA-ETYPE-INFO2
                parse_preauth_info(&resp)
                    .unwrap_or_else(|| {
                        debug!("No PA-ETYPE-INFO2 in error, using default salt");
                        (crypto::ETYPE_AES256_CTS, format!("{}{}", realm, username))
                    })
            }
            Err(_) => {
                // Some KDCs might just give us the AS-REP without preauth
                // Try parsing as AS-REP — shouldn't happen but handle it
                (crypto::ETYPE_AES256_CTS, format!("{}{}", realm, username))
            }
        }
    };

    debug!("Server etype: {}, salt: {}", server_etype, server_salt);

    // Step 2: Build key from password + server salt, encrypt timestamp
    let key = if server_etype == crypto::ETYPE_RC4_HMAC {
        let hash = crate::network::ntlm::nt_hash(password);
        Key::new(server_etype, hash.to_vec())
    } else {
        crypto::string_to_key(server_etype, password, &server_salt)
    };
    debug!("Derived key: {}", hex::encode(&key.contents));

    let timestamp = build_pa_enc_timestamp(&key)?;
    debug!("PA-ENC-TIMESTAMP ({} bytes): {}", timestamp.len(), hex::encode(&timestamp));
    let etype_asn1: Vec<IntegerAsn1> = etypes.iter().map(|&e| IntegerAsn1(vec![e as u8])).collect();
    let body = build_kdc_req_body(&cname, &sname, &realm, &etype_asn1)?;

    let pa_data = PaData {
        padata_type: ExplicitContextTag1::from(IntegerAsn1(vec![PA_ENC_TIMESTAMP])),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1(timestamp)),
    };

    let as_req = AsReq::from(KdcReq {
        pvno: ExplicitContextTag1::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag2::from(IntegerAsn1(vec![AS_REQ_MSG_TYPE])),
        padata: Optional::from(Some(ExplicitContextTag3::from(Asn1SequenceOf::from(vec![
            pa_data,
        ])))),
        req_body: ExplicitContextTag4::from(body),
    });

    let raw = picky_asn1_der::to_vec(&as_req).map_err(|e| format!("AS-REQ encode: {}", e))?;
    let resp = kdc_exchange(kdc, 88, &raw).await?;

    match picky_asn1_der::from_bytes::<AsRep>(&resp) {
        Ok(as_rep) => {
            let enc_part = &as_rep.0.enc_part.0.cipher.0 .0;
            let rep_etype_bytes = &as_rep.0.enc_part.0.etype.0 .0;
            let rep_etype = parse_etype_int(rep_etype_bytes);

            let dec_key = if rep_etype == server_etype {
                key.clone()
            } else if rep_etype == crypto::ETYPE_RC4_HMAC {
                let hash = crate::network::ntlm::nt_hash(password);
                Key::new(rep_etype, hash.to_vec())
            } else {
                crypto::string_to_key(rep_etype, password, &server_salt)
            };

            let plain = crypto::krb_decrypt(&dec_key, AS_REP_ENC, enc_part)?;
            let kdc_rep = picky_asn1_der::from_bytes::<EncAsRepPart>(&plain)
                .map(|p| p.0)
                .map_err(|e| format!("decode EncASRepPart: {}", e))?;

            let session_key_bytes = kdc_rep.key.0.key_value.0 .0.clone();
            let session_etype = parse_etype_int(&kdc_rep.key.0.key_type.0 .0);
            debug!(
                "AS-REP: got TGT, session key {} bytes (etype {})",
                session_key_bytes.len(),
                session_etype
            );

            Ok(Tgt {
                ticket: as_rep.0.ticket.0.clone(),
                session_key: Key::new(session_etype, session_key_bytes),
                cname,
                crealm: realm,
            })
        }
        Err(_) => {
            let err = parse_krb_error(&resp);
            Err(format!("AS-REQ with preauth failed: {}", err))
        }
    }
}

fn build_kdc_req_body(
    cname: &PrincipalName,
    sname: &PrincipalName,
    realm: &str,
    etype_asn1: &[IntegerAsn1],
) -> Result<KdcReqBody, String> {
    Ok(KdcReqBody {
        kdc_options: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
            vec![0x40, 0x81, 0x00, 0x10],
        ))),
        cname: Optional::from(Some(ExplicitContextTag1::from(cname.clone()))),
        realm: ExplicitContextTag2::from(krb_string(realm)?),
        sname: Optional::from(Some(ExplicitContextTag3::from(sname.clone()))),
        from: Optional::from(None),
        till: ExplicitContextTag5::from(far_future_time()),
        rtime: Optional::from(None),
        nonce: ExplicitContextTag7::from(random_nonce()),
        etype: ExplicitContextTag8::from(Asn1SequenceOf::from(etype_asn1.to_vec())),
        addresses: Optional::from(None),
        enc_authorization_data: Optional::from(None),
        additional_tickets: Optional::from(None),
    })
}

fn parse_preauth_info(krb_error_der: &[u8]) -> Option<(i32, String)> {
    // Parse the raw KRB-ERROR DER to extract e-data containing PA-ETYPE-INFO2
    // KRB-ERROR has e-data at context tag [12]
    let (outer, _) = decode_element_simple(krb_error_der).ok()?;
    // Inside APPLICATION tag is a SEQUENCE
    let seq_data = if outer.tag & 0x20 != 0 {
        let (inner, _) = decode_element_simple(outer.data).ok()?;
        inner.data
    } else {
        outer.data
    };

    // Walk the SEQUENCE looking for context tag [12] (e-data)
    let mut pos = 0;
    let mut edata = None;
    while pos < seq_data.len() {
        let (elem, consumed) = decode_element_simple(&seq_data[pos..]).ok()?;
        if elem.tag == 0xac {
            // [12] EXPLICIT → OCTET STRING inside
            let (inner, _) = decode_element_simple(elem.data).ok()?;
            edata = Some(inner.data.to_vec());
        }
        pos += consumed;
    }

    let edata = edata?;
    // e-data is METHOD-DATA (SEQUENCE OF PA-DATA)
    let (seq_elem, _) = decode_element_simple(&edata).ok()?;
    let mut pos = 0;
    while pos < seq_elem.data.len() {
        let (pa, consumed) = decode_element_simple(&seq_elem.data[pos..]).ok()?;
        pos += consumed;
        // PA-DATA: SEQUENCE { [1] padata-type INTEGER, [2] padata-value OCTET STRING }
        let mut inner_pos = 0;
        let mut pa_type = 0u32;
        let mut pa_value = Vec::new();
        while inner_pos < pa.data.len() {
            let (field, fc) = decode_element_simple(&pa.data[inner_pos..]).ok()?;
            inner_pos += fc;
            match field.tag {
                0xa1 => {
                    let (int_elem, _) = decode_element_simple(field.data).ok()?;
                    pa_type = der_int_u32(int_elem.data);
                }
                0xa2 => {
                    let (oct_elem, _) = decode_element_simple(field.data).ok()?;
                    pa_value = oct_elem.data.to_vec();
                }
                _ => {}
            }
        }
        // PA-ETYPE-INFO2 = padata-type 19
        if pa_type == 19 && !pa_value.is_empty() {
            return parse_etype_info2(&pa_value);
        }
    }
    None
}

fn parse_etype_info2(data: &[u8]) -> Option<(i32, String)> {
    // ETYPE-INFO2 ::= SEQUENCE OF ETYPE-INFO2-ENTRY
    // ETYPE-INFO2-ENTRY ::= SEQUENCE { [0] etype INTEGER, [1] salt KerberosString OPTIONAL, ... }
    let (seq, _) = decode_element_simple(data).ok()?;
    let mut pos = 0;
    while pos < seq.data.len() {
        let (entry, consumed) = decode_element_simple(&seq.data[pos..]).ok()?;
        pos += consumed;
        let mut etype: i32 = 0;
        let mut salt = String::new();
        let mut inner_pos = 0;
        while inner_pos < entry.data.len() {
            let (field, fc) = decode_element_simple(&entry.data[inner_pos..]).ok()?;
            inner_pos += fc;
            match field.tag {
                0xa0 => {
                    let (int_elem, _) = decode_element_simple(field.data).ok()?;
                    etype = der_int_i32(int_elem.data);
                }
                0xa1 => {
                    let (str_elem, _) = decode_element_simple(field.data).ok()?;
                    salt = String::from_utf8_lossy(str_elem.data).to_string();
                }
                _ => {}
            }
        }
        if etype != 0 {
            trace!("ETYPE-INFO2 entry: etype={}, salt={:?}", etype, salt);
            return Some((etype, salt));
        }
    }
    None
}

struct SimpleElement<'a> {
    tag: u8,
    data: &'a [u8],
}

fn decode_element_simple(data: &[u8]) -> Result<(SimpleElement<'_>, usize), String> {
    if data.len() < 2 {
        return Err("too short".into());
    }
    let tag = data[0];
    let (len, hdr_len) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2)
    } else {
        let n = (data[1] & 0x7f) as usize;
        if data.len() < 2 + n {
            return Err("truncated length".into());
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[2 + i] as usize;
        }
        (l, 2 + n)
    };
    if data.len() < hdr_len + len {
        return Err("truncated content".into());
    }
    Ok((
        SimpleElement {
            tag,
            data: &data[hdr_len..hdr_len + len],
        },
        hdr_len + len,
    ))
}

fn der_int_u32(data: &[u8]) -> u32 {
    let mut val = 0u32;
    for &b in data {
        val = (val << 8) | b as u32;
    }
    val
}

fn der_int_i32(data: &[u8]) -> i32 {
    if data.is_empty() {
        return 0;
    }
    let negative = data[0] & 0x80 != 0;
    let mut val = if negative { -1i32 } else { 0i32 };
    for &b in data {
        val = (val << 8) | b as i32;
    }
    val
}

fn build_pa_enc_timestamp(key: &Key) -> Result<Vec<u8>, String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (y, m, d) = civil_from_days((now as i64).div_euclid(86_400));
    let tod = (now as i64).rem_euclid(86_400);

    let timestamp_str = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        y,
        m,
        d,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    );
    // PA-ENC-TS-ENC ::= SEQUENCE { patimestamp [0] KerberosTime, pausec [1] INTEGER OPTIONAL }
    let ts_bytes = encode_generalized_time(&timestamp_str);
    let pa_enc_ts = encode_sequence(&[encode_context_tag(0, &ts_bytes)]);
    let encrypted = crypto::krb_encrypt(key, 1, &pa_enc_ts); // key usage 1 = PA-ENC-TIMESTAMP
    let enc_data = encode_encrypted_data(key.enctype, &encrypted);
    Ok(enc_data)
}

// ── Minimal DER helpers for PA-ENC-TIMESTAMP ────────────────────────

fn encode_generalized_time(s: &str) -> Vec<u8> {
    let mut out = vec![0x18]; // GeneralizedTime tag
    encode_der_length(s.len(), &mut out);
    out.extend_from_slice(s.as_bytes());
    out
}

fn encode_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let content: Vec<u8> = items.iter().flat_map(|i| i.iter().copied()).collect();
    let mut out = vec![0x30];
    encode_der_length(content.len(), &mut out);
    out.extend_from_slice(&content);
    out
}

fn encode_context_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa0 | tag];
    encode_der_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn encode_integer_der(val: i32) -> Vec<u8> {
    let mut out = vec![0x02];
    let bytes = val.to_be_bytes();
    // Find first significant byte
    let start = bytes.iter().position(|&b| b != 0 && b != 0xff).unwrap_or(3);
    let significant = &bytes[start..];
    if significant.is_empty() || (val >= 0 && significant[0] & 0x80 != 0) {
        encode_der_length(significant.len() + 1, &mut out);
        out.push(0);
    } else {
        encode_der_length(significant.len(), &mut out);
    }
    out.extend_from_slice(significant);
    out
}

fn encode_octet_string_der(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x04];
    encode_der_length(data.len(), &mut out);
    out.extend_from_slice(data);
    out
}

fn encode_encrypted_data(etype: i32, cipher: &[u8]) -> Vec<u8> {
    // EncryptedData ::= SEQUENCE { etype [0] INTEGER, kvno [1] INTEGER OPTIONAL, cipher [2] OCTET STRING }
    let etype_enc = encode_context_tag(0, &encode_integer_der(etype));
    let cipher_enc = encode_context_tag(2, &encode_octet_string_der(cipher));
    encode_sequence(&[etype_enc, cipher_enc])
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn parse_etype_int(bytes: &[u8]) -> i32 {
    if bytes.is_empty() {
        return 0;
    }
    // Sign-extend
    let negative = bytes[0] & 0x80 != 0;
    let mut val: i32 = 0;
    for &b in bytes {
        val = (val << 8) | b as i32;
    }
    if negative && bytes.len() < 4 {
        let shift = 32 - (bytes.len() * 8);
        val = (val << shift) >> shift;
    }
    val
}

// ── TGT from ccache ─────────────────────────────────────────────────

pub fn tgt_from_ccache(cred: &super::ccache::CcacheCred) -> Result<Tgt, String> {
    let ticket: Ticket = picky_asn1_der::from_bytes(&cred.ticket)
        .map_err(|e| format!("decode ticket DER: {}", e))?;

    let realm = String::from_utf8_lossy(&cred.client.realm).to_string();
    let comps: Vec<String> = cred
        .client
        .components
        .iter()
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect();
    let parts: Vec<&str> = comps.iter().map(|s| s.as_str()).collect();
    let cname = principal_name(cred.client.name_type as u8, &parts)?;

    let etype = crypto::etype_from_key_len(cred.key.len());
    debug!(
        "TGT from ccache: {}@{} (session key {} bytes, etype {})",
        comps.join("/"),
        realm,
        cred.key.len(),
        etype
    );

    Ok(Tgt {
        ticket,
        session_key: Key::new(etype, cred.key.clone()),
        cname,
        crealm: realm,
    })
}

// ── TGS-REQ: TGT → service ticket ──────────────────────────────────

pub async fn get_service_ticket(
    tgt: &Tgt,
    spn: &str,
    kdc: &str,
) -> Result<ServiceTicket, String> {
    debug!("TGS-REQ for {} (realm {})", spn, tgt.crealm);

    let comps: Vec<&str> = spn.split('/').collect();
    let sname = principal_name(NT_SRV_INST, &comps)?;

    // Build AP-REQ as PA-TGS-REQ
    let authenticator = Authenticator::from(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        crealm: ExplicitContextTag1::from(krb_string(&tgt.crealm)?),
        cname: ExplicitContextTag2::from(tgt.cname.clone()),
        cksum: Optional::from(None),
        cusec: ExplicitContextTag4::from(IntegerAsn1(vec![0])),
        ctime: ExplicitContextTag5::from(now_kerberos_time()),
        subkey: Optional::from(None),
        seq_number: Optional::from(None),
        authorization_data: Optional::from(None),
    });
    let auth_der =
        picky_asn1_der::to_vec(&authenticator).map_err(|e| format!("authenticator: {}", e))?;
    let enc_auth = crypto::krb_encrypt(
        &tgt.session_key,
        TGS_REQ_PA_DATA_AP_REQ_AUTHENTICATOR,
        &auth_der,
    );

    let ap_req = ApReq::from(ApReqInner {
        pvno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag1::from(IntegerAsn1(vec![AP_REQ_MSG_TYPE])),
        ap_options: ExplicitContextTag2::from(BitStringAsn1::from(BitString::with_bytes(vec![
            0, 0, 0, 0,
        ]))),
        ticket: ExplicitContextTag3::from(tgt.ticket.clone()),
        authenticator: ExplicitContextTag4::from(encrypted_data(
            tgt.session_key.enctype,
            enc_auth,
        )),
    });
    let ap_der = picky_asn1_der::to_vec(&ap_req).map_err(|e| format!("AP-REQ: {}", e))?;

    let pa_tgs = PaData {
        padata_type: ExplicitContextTag1::from(IntegerAsn1(vec![PA_TGS_REQ])),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1(ap_der)),
    };

    // Prefer AES for the service-ticket session key, falling back to RC4.
    // The GSSAPI layer seals per-message tokens with whichever the KDC returns:
    // AES uses RFC 4121 CFX wrapping (EC=0, rotate by RRC), RC4 uses the
    // RFC 1964/4757 token. This works on hardened DCs (RC4 disabled → AES) and
    // on legacy ones (AES disabled → RC4).
    let etype_list = [crypto::ETYPE_AES256_CTS, crypto::ETYPE_AES128_CTS, crypto::ETYPE_RC4_HMAC];
    let etype_asn1: Vec<IntegerAsn1> = etype_list.iter().map(|&e| IntegerAsn1(vec![e as u8])).collect();

    let body = KdcReqBody {
        kdc_options: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(vec![
            0x40, 0x81, 0x00, 0x00,
        ]))),
        cname: Optional::from(None),
        realm: ExplicitContextTag2::from(krb_string(&tgt.crealm)?),
        sname: Optional::from(Some(ExplicitContextTag3::from(sname))),
        from: Optional::from(None),
        till: ExplicitContextTag5::from(far_future_time()),
        rtime: Optional::from(None),
        nonce: ExplicitContextTag7::from(random_nonce()),
        etype: ExplicitContextTag8::from(Asn1SequenceOf::from(etype_asn1)),
        addresses: Optional::from(None),
        enc_authorization_data: Optional::from(None),
        additional_tickets: Optional::from(None),
    };

    let tgs_req = TgsReq::from(KdcReq {
        pvno: ExplicitContextTag1::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag2::from(IntegerAsn1(vec![TGS_REQ_MSG_TYPE])),
        padata: Optional::from(Some(ExplicitContextTag3::from(Asn1SequenceOf::from(vec![
            pa_tgs,
        ])))),
        req_body: ExplicitContextTag4::from(body),
    });

    let raw = picky_asn1_der::to_vec(&tgs_req).map_err(|e| format!("TGS-REQ encode: {}", e))?;
    let resp = kdc_exchange(kdc, 88, &raw).await?;

    let tgs_rep: TgsRep = picky_asn1_der::from_bytes(&resp).map_err(|_| {
        let err = parse_krb_error(&resp);
        format!("TGS-REP: {}", err)
    })?;

    let enc = &tgs_rep.0.enc_part.0.cipher.0 .0;
    let plain = crypto::krb_decrypt(&tgt.session_key, TGS_REP_ENC_SESSION_KEY, enc)?;
    let kdc_rep = picky_asn1_der::from_bytes::<EncTgsRepPart>(&plain)
        .map(|p| p.0)
        .or_else(|_| picky_asn1_der::from_bytes::<EncAsRepPart>(&plain).map(|p| p.0))
        .map_err(|e| format!("decode EncKDCRepPart: {}", e))?;

    let session_key_bytes = kdc_rep.key.0.key_value.0 .0.clone();
    let session_etype = parse_etype_int(&kdc_rep.key.0.key_type.0 .0);
    debug!(
        "TGS-REP: service ticket for {}, session key {} bytes (etype {})",
        spn,
        session_key_bytes.len(),
        session_etype
    );

    Ok(ServiceTicket {
        ticket: tgs_rep.0.ticket.0.clone(),
        session_key: Key::new(session_etype, session_key_bytes),
        crealm: tgt.crealm.clone(),
        cname: tgt.cname.clone(),
    })
}

// ── U2U TGS-REQ for UnPAC-the-hash ─────────────────────────────────

pub async fn u2u_exchange(tgt: &Tgt, username: &str, kdc: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    debug!("U2U TGS-REQ for {}@{}", username, tgt.crealm);
    let tgs_req = build_u2u_tgs_req(tgt, username)?;
    let raw = picky_asn1_der::to_vec(&tgs_req).map_err(|e| format!("U2U TGS-REQ encode: {}", e))?;
    debug!("U2U TGS-REQ: {} bytes", raw.len());
    let resp = kdc_exchange(kdc, 88, &raw).await?;

    let tgs_rep: TgsRep = picky_asn1_der::from_bytes(&resp).map_err(|_| {
        let err = parse_krb_error(&resp);
        format!("U2U TGS-REP: {}", err)
    })?;

    // Decrypt the TGS-REP enc-part with session key (keyusage 8)
    let enc = &tgs_rep.0.enc_part.0.cipher.0 .0;
    let dec_rep = crypto::krb_decrypt(&tgt.session_key, TGS_REP_ENC_SESSION_KEY, enc)?;
    debug!("U2U TGS-REP enc-part decrypted: {} bytes", dec_rep.len());

    // The ticket's enc-part is encrypted with our TGT session key (enc-tkt-in-skey)
    let ticket_enc_cipher = &tgs_rep.0.ticket.0 .0.enc_part.0.cipher.0 .0;
    let dec_ticket = crypto::krb_decrypt(&tgt.session_key, 2, ticket_enc_cipher)?;
    debug!("U2U ticket decrypted: {} bytes", dec_ticket.len());

    Ok((dec_ticket, dec_rep))
}

fn build_u2u_tgs_req(tgt: &Tgt, username: &str) -> Result<TgsReq, String> {
    let authenticator = Authenticator::from(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        crealm: ExplicitContextTag1::from(krb_string(&tgt.crealm)?),
        cname: ExplicitContextTag2::from(tgt.cname.clone()),
        cksum: Optional::from(None),
        cusec: ExplicitContextTag4::from(IntegerAsn1(vec![0])),
        ctime: ExplicitContextTag5::from(now_kerberos_time()),
        subkey: Optional::from(None),
        seq_number: Optional::from(None),
        authorization_data: Optional::from(None),
    });
    let auth_der =
        picky_asn1_der::to_vec(&authenticator).map_err(|e| format!("authenticator: {}", e))?;
    let enc_auth = crypto::krb_encrypt(
        &tgt.session_key,
        TGS_REQ_PA_DATA_AP_REQ_AUTHENTICATOR,
        &auth_der,
    );

    let ap_req = ApReq::from(ApReqInner {
        pvno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag1::from(IntegerAsn1(vec![AP_REQ_MSG_TYPE])),
        ap_options: ExplicitContextTag2::from(BitStringAsn1::from(BitString::with_bytes(vec![
            0, 0, 0, 0,
        ]))),
        ticket: ExplicitContextTag3::from(tgt.ticket.clone()),
        authenticator: ExplicitContextTag4::from(encrypted_data(
            tgt.session_key.enctype,
            enc_auth,
        )),
    });
    let ap_der = picky_asn1_der::to_vec(&ap_req).map_err(|e| format!("AP-REQ: {}", e))?;

    let pa_tgs = PaData {
        padata_type: ExplicitContextTag1::from(IntegerAsn1(vec![PA_TGS_REQ])),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1(ap_der)),
    };

    // sname = user's own principal (NT_PRINCIPAL)
    let sname = principal_name(NT_PRINCIPAL, &[username])?;

    // kdc-options: forwardable + renewable + canonicalize + enc-tkt-in-skey
    // 0x40810008 with 3 unused trailing bits
    let etype_asn1: Vec<IntegerAsn1> = [
        crypto::ETYPE_AES256_CTS,
        crypto::ETYPE_AES128_CTS,
        crypto::ETYPE_RC4_HMAC,
    ]
    .iter()
    .map(|&e| IntegerAsn1(vec![e as u8]))
    .collect();

    let body = KdcReqBody {
        kdc_options: ExplicitContextTag0::from(BitStringAsn1::from(
            BitString::with_bytes_and_len(vec![0x40, 0x81, 0x00, 0x08], 29),
        )),
        cname: Optional::from(None),
        realm: ExplicitContextTag2::from(krb_string(&tgt.crealm)?),
        sname: Optional::from(Some(ExplicitContextTag3::from(sname))),
        from: Optional::from(None),
        till: ExplicitContextTag5::from(far_future_time()),
        rtime: Optional::from(None),
        nonce: ExplicitContextTag7::from(random_nonce()),
        etype: ExplicitContextTag8::from(Asn1SequenceOf::from(etype_asn1)),
        addresses: Optional::from(None),
        enc_authorization_data: Optional::from(None),
        additional_tickets: Optional::from(Some(ExplicitContextTag11::from(
            Asn1SequenceOf::from(vec![tgt.ticket.clone()]),
        ))),
    };

    Ok(TgsReq::from(KdcReq {
        pvno: ExplicitContextTag1::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag2::from(IntegerAsn1(vec![TGS_REQ_MSG_TYPE])),
        padata: Optional::from(Some(ExplicitContextTag3::from(Asn1SequenceOf::from(vec![
            pa_tgs,
        ])))),
        req_body: ExplicitContextTag4::from(body),
    }))
}

// ── Build AP-REQ for LDAP GSSAPI bind ───────────────────────────────

pub fn build_ap_req_for_ldap(st: &ServiceTicket, seq_number: u32) -> Result<(Vec<u8>, Key), String> {
    // Generate a random subkey for GSSAPI session encryption
    let subkey_len = match st.session_key.enctype {
        crypto::ETYPE_AES256_CTS => 32,
        crypto::ETYPE_AES128_CTS => 16,
        _ => 16,
    };

    // GSS checksum (RFC 4121 §4.1.1)
    // Flags: GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG | GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG
    let flags: u32 = 0x10 | 0x20 | 0x04 | 0x08;
    let mut gss_cksum = Vec::new();
    gss_cksum.extend_from_slice(&16u32.to_le_bytes()); // channel binding length
    gss_cksum.extend_from_slice(&[0u8; 16]); // channel binding (empty)
    gss_cksum.extend_from_slice(&flags.to_le_bytes());

    // No subkey in authenticator — GSSAPI session uses the TGS session key
    let authenticator = Authenticator::from(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        crealm: ExplicitContextTag1::from(krb_string(&st.crealm)?),
        cname: ExplicitContextTag2::from(st.cname.clone()),
        cksum: Optional::from(Some(ExplicitContextTag3::from(Checksum {
            cksumtype: ExplicitContextTag0::from(IntegerAsn1(vec![0x00, 0x80, 0x03])), // 0x8003 = GSS_CHECKSUM
            checksum: ExplicitContextTag1::from(OctetStringAsn1(gss_cksum)),
        }))),
        cusec: ExplicitContextTag4::from(IntegerAsn1(vec![0])),
        ctime: ExplicitContextTag5::from(now_kerberos_time()),
        subkey: Optional::from(None),
        seq_number: Optional::from(Some(ExplicitContextTag7::from(IntegerAsn1(
            seq_number.to_be_bytes().to_vec(),
        )))),
        authorization_data: Optional::from(None),
    });

    let auth_der =
        picky_asn1_der::to_vec(&authenticator).map_err(|e| format!("authenticator: {}", e))?;
    let enc_auth = crypto::krb_encrypt(&st.session_key, 11, &auth_der);

    // No mutual-required: AP-REQ options = 0 (empty)
    let ap_req = ApReq::from(ApReqInner {
        pvno: ExplicitContextTag0::from(IntegerAsn1(vec![5])),
        msg_type: ExplicitContextTag1::from(IntegerAsn1(vec![AP_REQ_MSG_TYPE])),
        ap_options: ExplicitContextTag2::from(BitStringAsn1::from(BitString::with_bytes(vec![
            0x00, 0x00, 0x00, 0x00,
        ]))),
        ticket: ExplicitContextTag3::from(st.ticket.clone()),
        authenticator: ExplicitContextTag4::from(encrypted_data(st.session_key.enctype, enc_auth)),
    });

    let ap_der = picky_asn1_der::to_vec(&ap_req).map_err(|e| format!("AP-REQ: {}", e))?;
    let gss_token = spnego_krb5_wrap(&ap_der);

    // Return the TGS session key — this is what the GSSAPI session will use
    let session_key = Key::new(st.session_key.enctype, st.session_key.contents.clone());
    Ok((gss_token, session_key))
}

// ── SPNEGO/GSS wrapping for AP-REQ ──────────────────────────────────

const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]; // 1.3.6.1.5.5.2
const KRB5_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02]; // 1.2.840.113554.1.2.2

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let mut b = Vec::new();
        let mut v = n;
        while v > 0 {
            b.insert(0, (v & 0xff) as u8);
            v >>= 8;
        }
        let mut out = vec![0x80 | b.len() as u8];
        out.extend_from_slice(&b);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// Parse SPNEGO negTokenResp to extract AP-REP, decrypt EncAPRepPart,
/// and return the server's subkey (acceptor subkey) if present.
/// `session_key` is the service ticket session key (used to encrypt the AP-REP enc-part).
/// `our_subkey` is the subkey we sent in the authenticator.
pub fn extract_ap_rep_subkey(
    spnego_resp: &[u8],
    session_key: &Key,
    our_subkey: &Key,
) -> Result<Option<Key>, String> {
    // SPNEGO negTokenResp: [1] SEQUENCE { [0] negResult, [1] mechOID, [2] responseToken }
    let (_, inner) = decode_context_tag(spnego_resp, 0xa1)?;
    let (_, seq) = decode_tlv_simple(&inner)?;

    // Find [2] responseToken
    let mut pos = 0;
    let mut response_token = None;
    while pos < seq.len() {
        let (tag, val, next) = decode_tlv_at(&seq, pos)?;
        if tag == 0xa2 {
            // OCTET STRING inside context [2]
            let (_, octets) = decode_tlv_simple(val)?;
            response_token = Some(octets.to_vec());
        }
        pos = next;
    }
    let response_token = response_token.ok_or("No responseToken in SPNEGO")?;

    // responseToken = GSS-Kerberos APPLICATION[0] { OID, TOK_ID(0x0200), AP-REP }
    let (_, app0_inner) = decode_tlv_simple(&response_token)?;
    // Skip KRB5 OID (06 09 ...)
    let (_, _, after_oid) = decode_tlv_at(app0_inner, 0)?;
    // Skip 2-byte TOK_ID (0x02 0x00 for AP-REP)
    if after_oid + 2 > app0_inner.len() || app0_inner[after_oid] != 0x02 || app0_inner[after_oid + 1] != 0x00 {
        return Err("Expected AP-REP TOK_ID 0x0200".into());
    }
    let ap_rep_der = &app0_inner[after_oid + 2..];

    // Parse AP-REP: APPLICATION[15] SEQUENCE { pvno[0], msg-type[1], enc-part[2] }
    let ap_rep: picky_krb::messages::ApRep =
        picky_asn1_der::from_bytes(ap_rep_der).map_err(|e| format!("parse AP-REP: {}", e))?;

    let enc_data = &ap_rep.0.enc_part.0;
    let etype = parse_int_from_asn1_bytes(&enc_data.etype.0 .0);
    let cipher = &enc_data.cipher.0 .0;

    // Decrypt EncAPRepPart: key usage 12 (AP_REP_ENCPART)
    // Per RFC 4120, AP-REP enc-part is encrypted with the session key from the ticket.
    // If the authenticator included a subkey, some implementations use that instead.
    let plain = crypto::krb_decrypt(session_key, 12, cipher)
        .or_else(|_| crypto::krb_decrypt(our_subkey, 12, cipher))
        .map_err(|e| format!("AP-REP decrypt: {}", e))?;

    // EncAPRepPart: APPLICATION[27] SEQUENCE { ctime[0], cusec[1], subkey[2]?, seq-number[3]? }
    // We need to extract the subkey from [2]
    let (_, enc_rep_seq) = decode_tlv_simple(&plain)?; // APPLICATION[27]
    let (_, seq_inner) = decode_tlv_simple(enc_rep_seq)?; // SEQUENCE

    let mut spos = 0;
    while spos < seq_inner.len() {
        let (tag, val, next) = decode_tlv_at(seq_inner, spos)?;
        if tag == 0xa2 {
            // subkey: EncryptionKey SEQUENCE { [0] keytype INTEGER, [1] keyvalue OCTET STRING }
            let (_, key_seq) = decode_tlv_simple(val)?;
            let mut kpos = 0;
            let mut key_etype = 0i32;
            let mut key_bytes = Vec::new();
            while kpos < key_seq.len() {
                let (ktag, kval, knext) = decode_tlv_at(key_seq, kpos)?;
                if ktag == 0xa0 {
                    let (_, int_bytes) = decode_tlv_simple(kval)?;
                    key_etype = parse_int_from_asn1_bytes(int_bytes);
                } else if ktag == 0xa1 {
                    let (_, octets) = decode_tlv_simple(kval)?;
                    key_bytes = octets.to_vec();
                }
                kpos = knext;
            }
            if !key_bytes.is_empty() {
                tracing::debug!("AP-REP subkey: etype={}, {} bytes", key_etype, key_bytes.len());
                return Ok(Some(Key::new(key_etype, key_bytes)));
            }
        }
        spos = next;
    }

    Ok(None) // No subkey in AP-REP (use initiator's subkey)
}

fn decode_context_tag(data: &[u8], expected_tag: u8) -> Result<(u8, Vec<u8>), String> {
    if data.is_empty() || data[0] != expected_tag {
        return Err(format!("expected tag 0x{:02x}, got 0x{:02x}", expected_tag, data.get(0).copied().unwrap_or(0)));
    }
    let (_, val) = decode_tlv_simple(data)?;
    Ok((expected_tag, val.to_vec()))
}

fn decode_tlv_simple(data: &[u8]) -> Result<(u8, &[u8]), String> {
    if data.len() < 2 {
        return Err("TLV too short".into());
    }
    let tag = data[0];
    let (len, hdr_len) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2)
    } else {
        let num = (data[1] & 0x7f) as usize;
        if data.len() < 2 + num {
            return Err("TLV length bytes truncated".into());
        }
        let mut len = 0usize;
        for i in 0..num {
            len = (len << 8) | data[2 + i] as usize;
        }
        (len, 2 + num)
    };
    if data.len() < hdr_len + len {
        return Err(format!("TLV truncated: need {} have {}", hdr_len + len, data.len()));
    }
    Ok((tag, &data[hdr_len..hdr_len + len]))
}

fn decode_tlv_at(data: &[u8], pos: usize) -> Result<(u8, &[u8], usize), String> {
    if pos >= data.len() {
        return Err("past end".into());
    }
    let tag = data[pos];
    let (len, hdr_len) = if data[pos + 1] & 0x80 == 0 {
        (data[pos + 1] as usize, 2)
    } else {
        let num = (data[pos + 1] & 0x7f) as usize;
        let mut len = 0usize;
        for i in 0..num {
            len = (len << 8) | data[pos + 2 + i] as usize;
        }
        (len, 2 + num)
    };
    let start = pos + hdr_len;
    Ok((tag, &data[start..start + len], start + len))
}

fn parse_int_from_asn1_bytes(data: &[u8]) -> i32 {
    let mut val = 0i32;
    for &b in data {
        val = (val << 8) | b as i32;
    }
    val
}

fn spnego_krb5_wrap(ap_req_der: &[u8]) -> Vec<u8> {
    // GSS-Kerberos mechToken: [APPLICATION 0] { krb5-OID, TOK_ID=0x0100, AP-REQ }
    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv(0x06, KRB5_OID));
    inner.extend_from_slice(&[0x01, 0x00]); // TOK_ID = AP-REQ
    inner.extend_from_slice(ap_req_der);
    let mech_token = tlv(0x60, &inner);

    // SPNEGO negTokenInit
    let mech_types = tlv(0x30, &tlv(0x06, KRB5_OID));
    let mut neg_init = Vec::new();
    neg_init.extend_from_slice(&tlv(0xa0, &mech_types)); // mechTypes [0]
    neg_init.extend_from_slice(&tlv(0xa2, &tlv(0x04, &mech_token))); // mechToken [2]

    let neg_token = tlv(0xa0, &tlv(0x30, &neg_init));
    let mut outer = Vec::new();
    outer.extend_from_slice(&tlv(0x06, SPNEGO_OID));
    outer.extend_from_slice(&neg_token);
    tlv(0x60, &outer)
}
