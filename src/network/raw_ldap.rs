/// Raw async LDAP client with NTLM/Kerberos SASL authentication and session encryption.
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tracing::{debug, trace};

use super::ber::*;
use super::kerberos::gssapi::GssapiSession;
use super::ntlm::{
    self, NtlmSessionSecurity,
    build_authenticate, build_negotiate, parse_challenge,
    spnego_unwrap_response, spnego_wrap_authenticate, spnego_wrap_negotiate,
};

enum SessionSecurity {
    Ntlm(NtlmSessionSecurity),
    Gssapi(GssapiSession),
}

// ── Async stream abstraction (plain TCP or TLS) ────────────────────

enum LdapStream {
    Plain(TcpStream),
    Tls(TlsStream<TcpStream>),
}

impl AsyncRead for LdapStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            LdapStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LdapStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            LdapStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            LdapStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(s) => Pin::new(s).poll_flush(cx),
            LdapStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            LdapStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ── LDAP constants ──────────────────────────────────────────────────

const TAG_BIND_REQUEST: u8 = 0x60;
const TAG_BIND_RESPONSE: u8 = 0x61;
const TAG_UNBIND_REQUEST: u8 = 0x42;
const TAG_SEARCH_REQUEST: u8 = 0x63;
const TAG_SEARCH_ENTRY: u8 = 0x64;
const TAG_SEARCH_DONE: u8 = 0x65;
const TAG_SEARCH_REF: u8 = 0x73;
const TAG_MODIFY_REQUEST: u8 = 0x66;
const TAG_MODIFY_RESPONSE: u8 = 0x67;
const TAG_ADD_REQUEST: u8 = 0x68;
const TAG_ADD_RESPONSE: u8 = 0x69;
const TAG_DEL_REQUEST: u8 = 0x4a;
const TAG_DEL_RESPONSE: u8 = 0x6b;
const TAG_MODDN_REQUEST: u8 = 0x6c;
const TAG_MODDN_RESPONSE: u8 = 0x6d;

const LDAP_RESULT_SASL_BIND_IN_PROGRESS: i64 = 14;

// ── Scope enum ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum LdapScope {
    Base = 0,
    OneLevel = 1,
    Subtree = 2,
}

// ── Search entry ────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct RawSearchEntry {
    pub dn: String,
    pub attrs: HashMap<String, Vec<String>>,
    pub bin_attrs: HashMap<String, Vec<Vec<u8>>>,
}

// ── LDAP control ────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct LdapControl {
    pub oid: String,
    pub critical: bool,
    pub value: Option<Vec<u8>>,
}

impl LdapControl {
    pub fn new(oid: &str, critical: bool, value: Option<Vec<u8>>) -> Self {
        Self {
            oid: oid.to_string(),
            critical,
            value,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut items = vec![encode_octet_string(self.oid.as_bytes())];
        if self.critical {
            items.push(encode_boolean(true));
        }
        if let Some(ref val) = self.value {
            items.push(encode_octet_string(val));
        }
        encode_sequence(&items)
    }
}

// ── Modify operation ────────────────────────────────────────────────

pub enum ModOp {
    Add(String, Vec<Vec<u8>>),
    Delete(String, Vec<Vec<u8>>),
    Replace(String, Vec<Vec<u8>>),
}

// ── Raw LDAP client ─────────────────────────────────────────────────

pub struct RawLdapClient {
    stream: LdapStream,
    msg_id: i32,
    session_security: Option<SessionSecurity>,
    read_buf: Vec<u8>,
    tls: bool,
}

impl RawLdapClient {
    pub async fn connect(host: &str, port: u16) -> Result<Self, String> {
        let addr = format!("{}:{}", host, port);
        debug!("Raw LDAP connecting to {}", addr);
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("TCP connect failed: {}", e))?;
        Ok(Self {
            stream: LdapStream::Plain(stream),
            msg_id: 0,
            session_security: None,
            read_buf: Vec::with_capacity(8192),
            tls: false,
        })
    }

    pub async fn connect_tls(host: &str, port: u16, server_name: &str) -> Result<Self, String> {
        let addr = format!("{}:{}", host, port);
        debug!("Raw LDAPS connecting to {} (TLS, server={})", addr, server_name);
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("TCP connect failed: {}", e))?;

        // Accept any certificate — pentesting tools must work against
        // DCs with self-signed or internal-CA certs.
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let sni = rustls_pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|e| format!("Invalid server name '{}': {}", server_name, e))?;

        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {}", e))?;

        debug!("TLS handshake successful");
        Ok(Self {
            stream: LdapStream::Tls(tls_stream),
            msg_id: 0,
            session_security: None,
            read_buf: Vec::with_capacity(8192),
            tls: true,
        })
    }

    fn next_id(&mut self) -> i32 {
        self.msg_id += 1;
        self.msg_id
    }

    // ── Wire protocol ───────────────────────────────────────────────

    async fn send_raw(&mut self, data: &[u8]) -> Result<(), String> {
        match &mut self.session_security {
            Some(SessionSecurity::Ntlm(sec)) => {
                let sealed = sec.seal(data);
                let len = (sealed.len() as u32).to_be_bytes();
                self.stream.write_all(&len).await.map_err(|e| format!("Write SASL length: {}", e))?;
                self.stream.write_all(&sealed).await.map_err(|e| format!("Write SASL data: {}", e))?;
            }
            Some(SessionSecurity::Gssapi(sec)) => {
                let wrapped = sec.wrap(data);
                debug!("GSSAPI send: plaintext={} bytes, wrapped={} bytes, first 32: {}",
                       data.len(), wrapped.len(), hex::encode(&wrapped[..std::cmp::min(32, wrapped.len())]));
                self.stream.write_all(&wrapped).await.map_err(|e| format!("Write GSSAPI: {}", e))?;
            }
            None => {
                self.stream.write_all(data).await.map_err(|e| format!("Write: {}", e))?;
            }
        }
        self.stream.flush().await.map_err(|e| format!("Flush: {}", e))?;
        Ok(())
    }

    async fn recv_raw(&mut self) -> Result<Vec<u8>, String> {
        if self.session_security.is_some() {
            // SASL framing: 4-byte BE length + sealed data
            let mut len_buf = [0u8; 4];
            self.read_exact(&mut len_buf).await?;
            let len = u32::from_be_bytes(len_buf) as usize;
            debug!("SASL recv: len_bytes={:02x}{:02x}{:02x}{:02x} len={}",
                   len_buf[0], len_buf[1], len_buf[2], len_buf[3], len);
            if len > 16_777_216 {
                return Err(format!("SASL length too large: {} — likely framing error", len));
            }
            let mut data = vec![0u8; len];
            self.read_exact(&mut data).await?;
            debug!("SASL recv: data first 32 bytes: {}", hex::encode(&data[..std::cmp::min(32, data.len())]));
            match &mut self.session_security {
                Some(SessionSecurity::Ntlm(sec)) => sec.unseal(&data),
                Some(SessionSecurity::Gssapi(sec)) => sec.unwrap(&data),
                None => unreachable!(),
            }
        } else {
            self.recv_ber_message().await
        }
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let mut filled = 0;
        // Drain from read_buf first
        let from_buf = std::cmp::min(self.read_buf.len(), buf.len());
        if from_buf > 0 {
            buf[..from_buf].copy_from_slice(&self.read_buf[..from_buf]);
            self.read_buf.drain(..from_buf);
            filled = from_buf;
        }
        while filled < buf.len() {
            let n = self
                .stream
                .read(&mut buf[filled..])
                .await
                .map_err(|e| format!("Read: {}", e))?;
            if n == 0 {
                return Err("Connection closed".into());
            }
            filled += n;
        }
        Ok(())
    }

    async fn recv_ber_message(&mut self) -> Result<Vec<u8>, String> {
        // Read enough to determine the full BER message length
        // We need: tag(1) + length(1-5) + content(N)
        loop {
            if self.read_buf.len() >= 2 {
                // Try to parse the length to determine total message size
                match decode_ber_length(&self.read_buf[1..]) {
                    Ok((content_len, len_size)) => {
                        let total = 1 + len_size + content_len;
                        if self.read_buf.len() >= total {
                            let msg = self.read_buf[..total].to_vec();
                            self.read_buf.drain(..total);
                            return Ok(msg);
                        }
                        // Need more data — read up to what we need
                        let needed = total - self.read_buf.len();
                        let mut tmp = vec![0u8; needed.max(4096)];
                        let n = self
                            .stream
                            .read(&mut tmp)
                            .await
                            .map_err(|e| format!("Read: {}", e))?;
                        if n == 0 {
                            return Err("Connection closed while reading BER message".into());
                        }
                        self.read_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(_) => {
                        // Need more bytes for the length field
                    }
                }
            }
            // Read more data
            let mut tmp = [0u8; 4096];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("Read: {}", e))?;
            if n == 0 {
                return Err("Connection closed".into());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn build_ldap_message(
        &mut self,
        protocol_op: Vec<u8>,
        controls: Option<&[LdapControl]>,
    ) -> (i32, Vec<u8>) {
        let id = self.next_id();
        let mut items = vec![encode_integer(id as i64), protocol_op];
        if let Some(ctrls) = controls {
            let ctrl_items: Vec<Vec<u8>> = ctrls.iter().map(|c| c.encode()).collect();
            let ctrl_seq: Vec<u8> = ctrl_items.into_iter().flatten().collect();
            items.push(encode_tlv(0xa0, &ctrl_seq));
        }
        (id, encode_sequence(&items))
    }

    fn build_ldap_message_with_id(
        id: i32,
        protocol_op: Vec<u8>,
    ) -> Vec<u8> {
        encode_sequence(&[encode_integer(id as i64), protocol_op])
    }

    async fn send_ldap(
        &mut self,
        protocol_op: Vec<u8>,
        controls: Option<&[LdapControl]>,
    ) -> Result<i32, String> {
        let (id, msg) = self.build_ldap_message(protocol_op, controls);
        trace!("Sending LDAP message id={} len={}", id, msg.len());
        self.send_raw(&msg).await?;
        Ok(id)
    }

    async fn recv_ldap(&mut self) -> Result<(i32, BerElement), String> {
        // If we have leftover data in read_buf from a previous SASL frame that
        // contained multiple LDAP messages, try parsing from that first.
        if self.session_security.is_some() && !self.read_buf.is_empty() {
            if let Ok((envelope, consumed)) = decode_element(&self.read_buf) {
                let remaining = self.read_buf[consumed..].to_vec();
                self.read_buf = remaining;
                let children = envelope.children()?;
                if children.len() >= 2 {
                    let msg_id = children[0].as_integer() as i32;
                    trace!("Received LDAP message id={} tag=0x{:02x} (from buffer)", msg_id, children[1].tag);
                    return Ok((msg_id, children[1].clone()));
                }
            }
        }

        let raw = self.recv_raw().await?;

        // A SASL frame may contain multiple concatenated LDAP messages.
        // Parse one and buffer the rest.
        let (envelope, consumed) = decode_element(&raw)?;
        if consumed < raw.len() {
            trace!("SASL frame had {} extra bytes after first message", raw.len() - consumed);
            self.read_buf.extend_from_slice(&raw[consumed..]);
        }

        let children = envelope.children()?;
        if children.len() < 2 {
            return Err("Invalid LDAP message: too few elements".into());
        }
        let msg_id = children[0].as_integer() as i32;
        trace!("Received LDAP message id={} tag=0x{:02x}", msg_id, children[1].tag);
        Ok((msg_id, children[1].clone()))
    }

    /// Like recv_ldap but also returns response controls (element [2] tag 0xa0).
    async fn recv_ldap_with_controls(&mut self) -> Result<(i32, BerElement, Vec<LdapControl>), String> {
        let raw = if self.session_security.is_some() && !self.read_buf.is_empty() {
            if let Ok((envelope, consumed)) = decode_element(&self.read_buf) {
                let remaining = self.read_buf[consumed..].to_vec();
                self.read_buf = remaining;
                envelope
            } else {
                let raw = self.recv_raw().await?;
                let (envelope, consumed) = decode_element(&raw)?;
                if consumed < raw.len() {
                    self.read_buf.extend_from_slice(&raw[consumed..]);
                }
                envelope
            }
        } else {
            let raw = self.recv_raw().await?;
            let (envelope, consumed) = decode_element(&raw)?;
            if consumed < raw.len() {
                self.read_buf.extend_from_slice(&raw[consumed..]);
            }
            envelope
        };

        let children = raw.children()?;
        if children.len() < 2 {
            return Err("Invalid LDAP message".into());
        }
        let msg_id = children[0].as_integer() as i32;
        let mut controls = Vec::new();
        // Controls are at children[2] with tag 0xa0
        if children.len() > 2 && children[2].tag == 0xa0 {
            if let Ok(ctrl_elems) = children[2].children() {
                for ctrl_elem in &ctrl_elems {
                    if let Ok(parts) = ctrl_elem.children() {
                        let oid = if !parts.is_empty() { parts[0].as_string() } else { continue };
                        let mut critical = false;
                        let mut value = None;
                        for p in parts.iter().skip(1) {
                            if p.tag == 0x01 { // BOOLEAN
                                critical = !p.data.is_empty() && p.data[0] != 0;
                            } else if p.tag == 0x04 { // OCTET STRING
                                value = Some(p.data.clone());
                            }
                        }
                        controls.push(LdapControl { oid, critical, value });
                    }
                }
            }
        }
        Ok((msg_id, children[1].clone(), controls))
    }

    fn parse_ldap_result(elem: &BerElement) -> Result<(i64, String, String, Option<Vec<u8>>), String> {
        let children = elem.children()?;
        let result_code = if !children.is_empty() {
            children[0].as_integer()
        } else {
            return Err("No resultCode in response".into());
        };
        let matched_dn = children.get(1).map(|c| c.as_string()).unwrap_or_default();
        let diag_msg = children.get(2).map(|c| c.as_string()).unwrap_or_default();
        // Server SASL creds in [7] context tag
        let sasl_creds = children.iter().find(|c| c.tag == 0x87).map(|c| c.data.clone());
        Ok((result_code, matched_dn, diag_msg, sasl_creds))
    }

    // ── Simple bind ─────────────────────────────────────────────────

    pub async fn simple_bind(&mut self, dn: &str, password: &str) -> Result<(), String> {
        let bind_req = encode_tlv(
            TAG_BIND_REQUEST,
            &[
                encode_integer(3),
                encode_octet_string(dn.as_bytes()),
                encode_tlv(0x80, password.as_bytes()),
            ]
            .concat(),
        );
        self.send_ldap(bind_req, None).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
        if rc != 0 {
            return Err(format!("Simple bind failed: rc={} {}", rc, diag));
        }
        debug!("Simple bind successful");
        Ok(())
    }

    // ── NTLM SASL bind ─────────────────────────────────────────────

    pub async fn ntlm_bind(
        &mut self,
        domain: &str,
        username: &str,
        password: &str,
        nt_hash: Option<&[u8]>,
    ) -> Result<(), String> {
        debug!("Starting NTLM SASL bind as {}\\{}", domain, username);

        // Step 1: Send NTLM Negotiate wrapped in SPNEGO
        let negotiate = build_negotiate();
        let spnego_init = spnego_wrap_negotiate(&negotiate);

        let bind_req = encode_tlv(
            TAG_BIND_REQUEST,
            &[
                encode_integer(3),
                encode_octet_string(b""),
                encode_tlv(
                    0xa3,
                    &[
                        encode_octet_string(b"GSS-SPNEGO"),
                        encode_octet_string(&spnego_init),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );

        let id = self.send_ldap(bind_req, None).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, sasl_creds) = Self::parse_ldap_result(&resp)?;

        if rc != LDAP_RESULT_SASL_BIND_IN_PROGRESS {
            return Err(format!(
                "Expected SASL_BIND_IN_PROGRESS (14), got rc={} {}",
                rc, diag
            ));
        }
        debug!("Got SASL challenge (rc=14)");

        let server_token = sasl_creds.ok_or("No server SASL credentials in challenge")?;

        // Unwrap SPNEGO to get NTLM Challenge
        let ntlm_challenge_bytes = spnego_unwrap_response(&server_token)?;
        let challenge = parse_challenge(&ntlm_challenge_bytes)?;
        debug!(
            "NTLM Challenge: flags=0x{:08x}, target_info_len={}",
            challenge.flags,
            challenge.target_info.len()
        );

        // Step 2: Build NTLM Authenticate and send
        let auth_result = build_authenticate(&challenge, username, password, domain, nt_hash);
        let spnego_resp = spnego_wrap_authenticate(&auth_result.message);

        let bind_req2 = encode_tlv(
            TAG_BIND_REQUEST,
            &[
                encode_integer(3),
                encode_octet_string(b""),
                encode_tlv(
                    0xa3,
                    &[
                        encode_octet_string(b"GSS-SPNEGO"),
                        encode_octet_string(&spnego_resp),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );

        // Use same message ID for the continuation
        let msg = Self::build_ldap_message_with_id(id, bind_req2);
        self.send_raw(&msg).await?;
        let (_, resp2) = self.recv_ldap().await?;
        let (rc2, _, diag2, _) = Self::parse_ldap_result(&resp2)?;

        if rc2 != 0 {
            return Err(format!("NTLM SASL bind failed: rc={} {}", rc2, diag2));
        }

        // Set up session security (sealing)
        let negotiated_seal = challenge.flags & ntlm::NTLMSSP_NEGOTIATE_SEAL != 0;
        if negotiated_seal {
            debug!("NTLM sealing enabled — all subsequent messages will be encrypted");
            self.session_security = Some(SessionSecurity::Ntlm(NtlmSessionSecurity::new(&auth_result.exported_session_key)));
        } else {
            debug!("NTLM bind succeeded without sealing");
        }

        debug!("NTLM SASL bind successful");
        Ok(())
    }

    // ── Kerberos GSSAPI SASL bind ────────────────────────────────────

    pub async fn kerberos_bind(
        &mut self,
        service_ticket: &super::kerberos::client::ServiceTicket,
    ) -> Result<(), String> {
        use super::kerberos::client::build_ap_req_for_ldap;

        debug!("Starting Kerberos GSSAPI SASL bind");

        let seq_number = 0u32;
        let (gss_token, subkey) = build_ap_req_for_ldap(service_ticket, seq_number)?;
        debug!("Our AP-REQ subkey (etype={}, {} bytes): {}",
               subkey.enctype, subkey.contents.len(), hex::encode(&subkey.contents));
        debug!("Service ticket session key (etype={}, {} bytes): {}",
               service_ticket.session_key.enctype, service_ticket.session_key.contents.len(),
               hex::encode(&service_ticket.session_key.contents));

        // Step 1: Send AP-REQ in SASL GSSAPI bind
        let bind_req = encode_tlv(
            TAG_BIND_REQUEST,
            &[
                encode_integer(3),
                encode_octet_string(b""),
                encode_tlv(
                    0xa3,
                    &[
                        encode_octet_string(b"GSS-SPNEGO"),
                        encode_octet_string(&gss_token),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );

        let id = self.send_ldap(bind_req, None).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, sasl_creds) = Self::parse_ldap_result(&resp)?;

        if rc == LDAP_RESULT_SASL_BIND_IN_PROGRESS {
            debug!("Got Kerberos AP-REP (rc=14), sending security layer negotiation");

            // Step 2: Process AP-REP — the server's security layer token is in sasl_creds.
            // We need to unwrap it to get the server's supported security layers,
            // then send back our choice.
            // For now, we wrap our security layer choice with GSSAPI.
            let sec_layer_data: [u8; 4] = [0x04, 0x00, 0xFF, 0xFF];

            // Wrap the security layer bytes with GSSAPI
            let mut session = super::kerberos::gssapi::GssapiSession::new(
                subkey.clone(),
                seq_number,
            );
            let wrapped = session.wrap(&sec_layer_data);

            let bind_req2 = encode_tlv(
                TAG_BIND_REQUEST,
                &[
                    encode_integer(3),
                    encode_octet_string(b""),
                    encode_tlv(
                        0xa3,
                        &[
                            encode_octet_string(b"GSS-SPNEGO"),
                            encode_octet_string(&wrapped),
                        ]
                        .concat(),
                    ),
                ]
                .concat(),
            );

            let msg = Self::build_ldap_message_with_id(id + 1, bind_req2);
            self.send_raw(&msg).await?;
            let (_, resp2) = self.recv_ldap().await?;
            let (rc2, _, diag2, _) = Self::parse_ldap_result(&resp2)?;

            if rc2 != 0 {
                return Err(format!("Kerberos GSSAPI bind failed: rc={} {}", rc2, diag2));
            }
        } else if rc == 0 {
            let creds_len = sasl_creds.as_ref().map(|c| c.len()).unwrap_or(0);
            debug!("Kerberos SPNEGO accepted (rc=0), sasl_creds={} bytes", creds_len);
        } else {
            return Err(format!(
                "Kerberos GSSAPI: unexpected rc={} {}", rc, diag
            ));
        }

        // Use the TGS session key for GSSAPI — subkey is the same as TGS session key
        // (we don't generate a separate subkey in the authenticator)
        debug!("GSSAPI session key (etype={}, {} bytes): {}",
               subkey.enctype, subkey.contents.len(), hex::encode(&subkey.contents));
        debug!("Kerberos GSSAPI sealing enabled — all subsequent messages will be encrypted");
        self.session_security = Some(SessionSecurity::Gssapi(
            GssapiSession::new(subkey, seq_number),
        ));

        debug!("Kerberos GSSAPI SASL bind successful");
        Ok(())
    }

    // ── Search ──────────────────────────────────────────────────────

    pub async fn search(
        &mut self,
        base: &str,
        scope: LdapScope,
        filter: &str,
        attrs: &[&str],
        controls: Option<&[LdapControl]>,
    ) -> Result<Vec<RawSearchEntry>, String> {
        let filter_encoded = encode_ldap_filter(filter)?;

        let attr_items: Vec<Vec<u8>> = attrs
            .iter()
            .map(|a| encode_octet_string(a.as_bytes()))
            .collect();
        let attrs_seq = encode_sequence(&attr_items);

        let search_req = encode_tlv(
            TAG_SEARCH_REQUEST,
            &[
                encode_octet_string(base.as_bytes()),
                encode_enumerated(scope as i64),
                encode_enumerated(0), // derefAliases = neverDerefAliases
                encode_integer(0),    // sizeLimit = 0 (no limit)
                encode_integer(0),    // timeLimit = 0
                encode_boolean(false), // typesOnly
                filter_encoded,
                attrs_seq,
            ]
            .concat(),
        );

        self.send_ldap(search_req, controls).await?;

        let mut entries = Vec::new();
        loop {
            let (_, resp) = self.recv_ldap().await?;
            match resp.tag {
                TAG_SEARCH_ENTRY => {
                    let entry = self.parse_search_entry(&resp)?;
                    entries.push(entry);
                }
                TAG_SEARCH_DONE => {
                    let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
                    if rc != 0 {
                        return Err(format!("Search failed: rc={} {}", rc, diag));
                    }
                    break;
                }
                TAG_SEARCH_REF => {
                    // Ignore referrals
                    continue;
                }
                _ => {
                    return Err(format!("Unexpected response tag: 0x{:02x}", resp.tag));
                }
            }
        }
        Ok(entries)
    }

    /// Paged search: returns all results across pages (RFC 2696).
    /// `page_size` = entries per page (typically 999).
    pub async fn paged_search(
        &mut self,
        base: &str,
        scope: LdapScope,
        filter: &str,
        attrs: &[&str],
        extra_controls: &[LdapControl],
        page_size: i32,
    ) -> Result<Vec<RawSearchEntry>, String> {
        let paged_oid = "1.2.840.113556.1.4.319";
        let mut all_entries = Vec::new();
        let mut cookie: Vec<u8> = Vec::new();

        loop {
            // Build paged control value: SEQUENCE { size INTEGER, cookie OCTET STRING }
            let paged_val = encode_sequence(&[
                encode_integer(page_size as i64),
                encode_octet_string(&cookie),
            ]);
            let paged_ctrl = LdapControl::new(paged_oid, true, Some(paged_val));

            let mut controls = extra_controls.to_vec();
            controls.push(paged_ctrl);

            let filter_encoded = encode_ldap_filter(filter)?;
            let attr_items: Vec<Vec<u8>> = attrs
                .iter()
                .map(|a| encode_octet_string(a.as_bytes()))
                .collect();
            let attrs_seq = encode_sequence(&attr_items);

            let search_req = encode_tlv(
                TAG_SEARCH_REQUEST,
                &[
                    encode_octet_string(base.as_bytes()),
                    encode_enumerated(scope as i64),
                    encode_enumerated(0),
                    encode_integer(0),
                    encode_integer(0),
                    encode_boolean(false),
                    filter_encoded,
                    attrs_seq,
                ]
                .concat(),
            );

            self.send_ldap(search_req, Some(&controls)).await?;

            let mut page_cookie = Vec::new();
            loop {
                let (_, resp, resp_controls) = self.recv_ldap_with_controls().await?;
                match resp.tag {
                    TAG_SEARCH_ENTRY => {
                        let entry = self.parse_search_entry(&resp)?;
                        all_entries.push(entry);
                    }
                    TAG_SEARCH_DONE => {
                        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
                        if rc != 0 {
                            return Err(format!("Paged search failed: rc={} {}", rc, diag));
                        }
                        for ctrl in &resp_controls {
                            if ctrl.oid == paged_oid {
                                if let Some(ref val) = ctrl.value {
                                    page_cookie = Self::extract_paged_cookie(val)?;
                                }
                            }
                        }
                        break;
                    }
                    TAG_SEARCH_REF => continue,
                    _ => {
                        return Err(format!("Unexpected tag: 0x{:02x}", resp.tag));
                    }
                }
            }

            if page_cookie.is_empty() {
                break;
            }
            cookie = page_cookie;
        }

        Ok(all_entries)
    }

    fn extract_paged_cookie(val: &[u8]) -> Result<Vec<u8>, String> {
        // val is a SEQUENCE { size INTEGER, cookie OCTET STRING }
        // First decode the outer SEQUENCE element
        let (seq_elem, _) = decode_element(val)?;
        // Then decode its children (INTEGER + OCTET STRING)
        let children = decode_elements(&seq_elem.data)?;
        if children.len() < 2 {
            return Ok(Vec::new());
        }
        let cookie = &children[1].data;
        if cookie.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(cookie.clone())
        }
    }

    fn parse_search_entry(&self, elem: &BerElement) -> Result<RawSearchEntry, String> {
        let children = elem.children()?;
        if children.len() < 2 {
            return Err("Invalid search entry".into());
        }
        let dn = children[0].as_string();
        let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
        let mut bin_attrs: HashMap<String, Vec<Vec<u8>>> = HashMap::new();

        let attr_list = children[1].children()?;
        for attr_elem in &attr_list {
            let parts = attr_elem.children()?;
            if parts.len() < 2 {
                continue;
            }
            let attr_name = parts[0].as_string();
            let values = parts[1].children()?;

            let mut str_vals = Vec::new();
            let mut byte_vals = Vec::new();
            for val in &values {
                byte_vals.push(val.data.clone());
                match std::str::from_utf8(&val.data) {
                    Ok(s) => str_vals.push(s.to_string()),
                    Err(_) => str_vals.push(hex::encode(&val.data)),
                }
            }
            attrs.insert(attr_name.clone(), str_vals);
            bin_attrs.insert(attr_name, byte_vals);
        }

        Ok(RawSearchEntry { dn, attrs, bin_attrs })
    }

    // ── Modify ──────────────────────────────────────────────────────

    pub async fn modify(
        &mut self,
        dn: &str,
        changes: Vec<ModOp>,
        controls: Option<&[LdapControl]>,
    ) -> Result<(), String> {
        let mut change_items = Vec::new();
        for op in &changes {
            let (op_code, attr_name, values) = match op {
                ModOp::Add(name, vals) => (0, name, vals),
                ModOp::Delete(name, vals) => (1, name, vals),
                ModOp::Replace(name, vals) => (2, name, vals),
            };
            let val_items: Vec<Vec<u8>> = values
                .iter()
                .map(|v| encode_octet_string(v))
                .collect();
            let partial_attr = encode_sequence(&[
                encode_octet_string(attr_name.as_bytes()),
                encode_set(&val_items),
            ]);
            change_items.push(encode_sequence(&[
                encode_enumerated(op_code),
                partial_attr,
            ]));
        }

        let modify_req = encode_tlv(
            TAG_MODIFY_REQUEST,
            &[
                encode_octet_string(dn.as_bytes()),
                encode_sequence(&change_items),
            ]
            .concat(),
        );

        self.send_ldap(modify_req, controls).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
        if rc != 0 {
            return Err(format!("Modify failed: rc={} {}", rc, diag));
        }
        Ok(())
    }

    // ── Add ─────────────────────────────────────────────────────────

    pub async fn add(
        &mut self,
        dn: &str,
        attrs: &[(&str, Vec<&[u8]>)],
        controls: Option<&[LdapControl]>,
    ) -> Result<(), String> {
        let mut attr_items = Vec::new();
        for (name, values) in attrs {
            let val_items: Vec<Vec<u8>> = values
                .iter()
                .map(|v| encode_octet_string(v))
                .collect();
            attr_items.push(encode_sequence(&[
                encode_octet_string(name.as_bytes()),
                encode_set(&val_items),
            ]));
        }

        let add_req = encode_tlv(
            TAG_ADD_REQUEST,
            &[
                encode_octet_string(dn.as_bytes()),
                encode_sequence(&attr_items),
            ]
            .concat(),
        );

        self.send_ldap(add_req, controls).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
        if rc != 0 {
            return Err(format!("Add failed: rc={} {}", rc, diag));
        }
        Ok(())
    }

    // ── Delete ──────────────────────────────────────────────────────

    pub async fn delete(&mut self, dn: &str, controls: Option<&[LdapControl]>) -> Result<(), String> {
        let del_req = encode_tlv(TAG_DEL_REQUEST, dn.as_bytes());
        self.send_ldap(del_req, controls).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
        if rc != 0 {
            return Err(format!("Delete failed: rc={} {}", rc, diag));
        }
        Ok(())
    }

    // ── ModifyDN ────────────────────────────────────────────────────

    pub async fn modify_dn(
        &mut self,
        dn: &str,
        new_rdn: &str,
        delete_old: bool,
        new_superior: Option<&str>,
        controls: Option<&[LdapControl]>,
    ) -> Result<(), String> {
        let mut inner = vec![
            encode_octet_string(dn.as_bytes()),
            encode_octet_string(new_rdn.as_bytes()),
            encode_boolean(delete_old),
        ];
        if let Some(sup) = new_superior {
            inner.push(encode_tlv(0x80, sup.as_bytes()));
        }
        let req = encode_tlv(TAG_MODDN_REQUEST, &inner.concat());
        self.send_ldap(req, controls).await?;
        let (_, resp) = self.recv_ldap().await?;
        let (rc, _, diag, _) = Self::parse_ldap_result(&resp)?;
        if rc != 0 {
            return Err(format!("ModifyDN failed: rc={} {}", rc, diag));
        }
        Ok(())
    }

    // ── Unbind ──────────────────────────────────────────────────────

    pub async fn unbind(&mut self) -> Result<(), String> {
        let req = encode_tlv(TAG_UNBIND_REQUEST, &[]);
        let (_, msg) = self.build_ldap_message(req, None);
        // Best-effort send, don't care about errors
        let _ = self.send_raw(&msg).await;
        Ok(())
    }

    pub fn is_sealed(&self) -> bool {
        self.session_security.is_some() || self.tls
    }
}

// ── TLS certificate verifier that accepts anything ─────────────────
// Pentesting tools must connect to DCs with self-signed or internal-CA certs.

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

fn decode_ber_length(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("No length byte".into());
    }
    if data[0] < 0x80 {
        Ok((data[0] as usize, 1))
    } else if data[0] == 0x80 {
        Err("Indefinite length".into())
    } else {
        let num = (data[0] & 0x7f) as usize;
        if data.len() < 1 + num {
            return Err("Truncated length".into());
        }
        let mut len = 0usize;
        for i in 0..num {
            len = (len << 8) | data[1 + i] as usize;
        }
        Ok((len, 1 + num))
    }
}
