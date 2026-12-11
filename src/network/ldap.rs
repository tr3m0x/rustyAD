use tracing::{debug, info, warn};

use crate::config::Config;
use crate::errors::{Result, RustyAdError};
use crate::formatters::ldap_types::SecurityDescriptor;
use crate::network::ber;

use super::raw_ldap::{LdapControl, LdapScope, ModOp, RawLdapClient, RawSearchEntry};

/// AD-aware LDAP client built on our raw LDAP implementation.
/// Supports both simple bind and NTLM SASL bind with encryption.
pub struct AdLdapClient {
    raw: RawLdapClient,
    active: bool,

    pub domain_nc: String,
    pub config_nc: String,
    pub schema_nc: String,
    pub app_ncs: Vec<String>,
    pub domain_name: String,
}

impl AdLdapClient {
    pub async fn connect(conf: &Config) -> Result<Self> {
        let port = conf.scheme.default_port();
        debug!("Connecting to {}:{}", conf.dc_ip, port);

        let mut raw = if conf.scheme.is_tls() {
            let sni = if conf.host.is_empty() { &conf.dc_ip } else { &conf.host };
            RawLdapClient::connect_tls(&conf.dc_ip, port, sni)
                .await
                .map_err(|e| RustyAdError::Connection(e))?
        } else {
            RawLdapClient::connect(&conf.dc_ip, port)
                .await
                .map_err(|e| RustyAdError::Connection(e))?
        };

        // Bind
        Self::bind(&mut raw, conf).await?;
        debug!("Bind successful (sealed={})", raw.is_sealed());

        // Read RootDSE
        let entries = raw
            .search(
                "",
                LdapScope::Base,
                "(objectClass=*)",
                &[
                    "defaultNamingContext",
                    "configurationNamingContext",
                    "schemaNamingContext",
                    "namingContexts",
                    "dnsHostName",
                ],
                None,
            )
            .await
            .map_err(|e| RustyAdError::Connection(e))?;

        let root_dse = entries
            .into_iter()
            .next()
            .ok_or_else(|| RustyAdError::Connection("Failed to read RootDSE".into()))?;

        let domain_nc = first_attr(&root_dse, "defaultNamingContext")
            .ok_or_else(|| RustyAdError::Connection("No defaultNamingContext".into()))?;
        let config_nc = first_attr(&root_dse, "configurationNamingContext")
            .ok_or_else(|| RustyAdError::Connection("No configurationNamingContext".into()))?;
        let schema_nc = first_attr(&root_dse, "schemaNamingContext")
            .ok_or_else(|| RustyAdError::Connection("No schemaNamingContext".into()))?;

        let all_ncs: Vec<String> = root_dse
            .attrs
            .get("namingContexts")
            .cloned()
            .unwrap_or_default();

        let app_ncs = all_ncs
            .into_iter()
            .filter(|nc| nc != &domain_nc && nc != &config_nc && nc != &schema_nc)
            .collect();

        let domain_name = dn_to_domain(&domain_nc);
        info!("Connected to {} (domain: {})", conf.host, domain_name);

        Ok(Self {
            raw,
            active: true,
            domain_nc,
            config_nc,
            schema_nc,
            app_ncs,
            domain_name,
        })
    }

    async fn bind(raw: &mut RawLdapClient, conf: &Config) -> Result<()> {
        // Certificate (PKINIT) authentication
        if let Some(ref cert_conf) = conf.certificate {
            return Self::certificate_bind(raw, conf, cert_conf).await;
        }

        // Kerberos authentication
        if conf.kerberos {
            return Self::kerberos_bind(raw, conf).await;
        }

        if conf.username.is_empty() && conf.password.is_empty() {
            debug!("Anonymous bind");
            raw.simple_bind("", "")
                .await
                .map_err(|e| RustyAdError::Auth(e))?;
            return Ok(());
        }

        if !conf.nthash.is_empty() {
            let hash_bytes = hex::decode(&conf.nthash)
                .map_err(|e| RustyAdError::Auth(format!("Invalid NT hash: {}", e)))?;
            debug!("NTLM pass-the-hash bind as {}\\{}", conf.domain, conf.username);
            raw.ntlm_bind(&conf.domain, &conf.username, "", Some(&hash_bytes))
                .await
                .map_err(|e| RustyAdError::Auth(e))?;
            return Ok(());
        }

        // Try NTLM SASL first (gives us encryption for unicodePwd etc.)
        debug!("NTLM SASL bind as {}\\{}", conf.domain, conf.username);
        match raw
            .ntlm_bind(&conf.domain, &conf.username, &conf.password, None)
            .await
        {
            Ok(()) => return Ok(()),
            Err(e) => {
                debug!("NTLM SASL bind failed: {} — falling back to simple bind", e);
            }
        }

        // Fallback: reconnect and try simple bind
        let port = conf.scheme.default_port();
        *raw = if conf.scheme.is_tls() {
            let sni = if conf.host.is_empty() { &conf.dc_ip } else { &conf.host };
            RawLdapClient::connect_tls(&conf.dc_ip, port, sni)
                .await
                .map_err(|e| RustyAdError::Connection(e))?
        } else {
            RawLdapClient::connect(&conf.dc_ip, port)
                .await
                .map_err(|e| RustyAdError::Connection(e))?
        };

        let bind_dn = if conf.username.contains('\\') || conf.username.contains('@') {
            conf.username.clone()
        } else if !conf.domain.is_empty() {
            format!("{}\\{}", conf.domain, conf.username)
        } else {
            conf.username.clone()
        };
        debug!("Simple bind as {}", bind_dn);
        raw.simple_bind(&bind_dn, &conf.password)
            .await
            .map_err(|e| RustyAdError::Auth(e))?;
        Ok(())
    }

    async fn certificate_bind(
        raw: &mut RawLdapClient,
        conf: &Config,
        cert_conf: &crate::config::CertConfig,
    ) -> Result<()> {
        use crate::network::kerberos::{client as krb_client, keycredential, pkinit};

        let cert_str = if let Some(ref kp) = cert_conf.key_path {
            format!("{}:{}", kp, cert_conf.cert_path)
        } else {
            cert_conf.cert_path.clone()
        };
        debug!("Loading certificate from: {}", cert_str);

        let (cert_der, key_der) = keycredential::load_cert_and_key(&cert_str)
            .map_err(|e| RustyAdError::Auth(format!("load cert: {}", e)))?;

        // Extract username from cert CN if not provided via -u
        let username = if !conf.username.is_empty() {
            conf.username.clone()
        } else {
            extract_cn_from_cert(&cert_der)
                .ok_or_else(|| RustyAdError::Auth(
                    "Cannot extract username from cert — pass -u <user>".into(),
                ))?
        };
        debug!("Certificate auth as {}@{}", username, conf.domain);

        let realm = conf.domain.to_uppercase();
        debug!("PKINIT auth as {}@{}", username, realm);

        let (tgt, _ccache_data, _cert_info) =
            pkinit::get_tgt_pkinit(&cert_der, &key_der, &username, &conf.domain, &conf.dc_ip)
                .await
                .map_err(|e| RustyAdError::Auth(format!("PKINIT: {}", e)))?;

        // Get service ticket for LDAP
        let ldap_spn = format!("ldap/{}", conf.host);
        debug!("Getting service ticket for {}", ldap_spn);
        let st = krb_client::get_service_ticket(&tgt, &ldap_spn, &conf.dc_ip)
            .await
            .map_err(|e| RustyAdError::Auth(format!("TGS-REQ: {}", e)))?;

        raw.kerberos_bind(&st)
            .await
            .map_err(|e| RustyAdError::Auth(format!("GSSAPI bind: {}", e)))?;

        Ok(())
    }

    async fn kerberos_bind(raw: &mut RawLdapClient, conf: &Config) -> Result<()> {
        use crate::network::kerberos::{ccache, client as krb_client};

        let realm = conf.domain.to_uppercase();
        let ldap_spn = format!("ldap/{}", conf.host);
        debug!("Kerberos auth for SPN {} (realm {})", ldap_spn, realm);

        // Get TGT: either from ccache or from password via AS-REQ
        let tgt = if let Some(ref ccache_path) = conf.ccache_path {
            debug!("Loading TGT from ccache: {}", ccache_path);
            let data = std::fs::read(ccache_path)
                .map_err(|e| RustyAdError::Auth(format!("Read ccache: {}", e)))?;
            let creds = ccache::parse_ccache(&data)
                .map_err(|e| RustyAdError::Auth(format!("Parse ccache: {}", e)))?;

            let tgt_cred = ccache::find_tgt(&creds)
                .ok_or_else(|| RustyAdError::Auth("No TGT found in ccache".into()))?;
            krb_client::tgt_from_ccache(tgt_cred)
                .map_err(|e| RustyAdError::Auth(format!("TGT from ccache: {}", e)))?
        } else if !conf.password.is_empty() {
            debug!("Getting TGT via AS-REQ (password)");
            krb_client::get_tgt_password(&conf.username, &conf.password, &realm, &conf.dc_ip)
                .await
                .map_err(|e| RustyAdError::Auth(format!("AS-REQ: {}", e)))?
        } else if !conf.nthash.is_empty() {
            debug!("Getting TGT via AS-REQ (RC4 pass-the-hash)");
            // For RC4 PTH, we use the NT hash as the RC4 key directly
            // We need to implement this path - for now, error
            return Err(RustyAdError::Auth(
                "Kerberos with NT hash requires ccache — use getTGT.py first".into(),
            ));
        } else {
            return Err(RustyAdError::Auth(
                "Kerberos auth needs password (-p) or ccache (-k ccache=/path)".into(),
            ));
        };

        // Get service ticket via TGS-REQ
        debug!("Getting service ticket for {}", ldap_spn);
        let st = krb_client::get_service_ticket(&tgt, &ldap_spn, &conf.dc_ip)
            .await
            .map_err(|e| RustyAdError::Auth(format!("TGS-REQ: {}", e)))?;

        // GSSAPI SASL bind
        raw.kerberos_bind(&st)
            .await
            .map_err(|e| RustyAdError::Auth(format!("GSSAPI bind: {}", e)))?;

        Ok(())
    }

    // ── Core search ─────────────────────────────────────────────────

    pub async fn dn_resolve(&mut self, identity: &str) -> Result<String> {
        if identity.to_lowercase().contains(",dc=") {
            return Ok(identity.to_string());
        }

        let filter = if identity.to_lowercase().starts_with("s-1-") {
            format!("(objectSid={})", identity)
        } else if identity.starts_with('{') {
            format!("(name={})", identity)
        } else if identity.contains('@') {
            format!("(userPrincipalName={})", identity)
        } else {
            format!("(sAMAccountName={})", identity)
        };

        let entries = self
            .raw
            .search(
                &self.domain_nc,
                LdapScope::Subtree,
                &filter,
                &["distinguishedName"],
                None,
            )
            .await
            .map_err(|e| RustyAdError::Generic(e))?;

        let mut dn = None;
        for entry in &entries {
            if dn.is_some() {
                return Err(RustyAdError::TooManyResults {
                    base: self.domain_nc.clone(),
                    filter,
                });
            }
            dn = first_attr(entry, "distinguishedName");
        }

        dn.ok_or_else(|| RustyAdError::NoResult {
            base: self.domain_nc.clone(),
            filter,
        })
    }

    pub async fn search(
        &mut self,
        base: &str,
        filter: &str,
        scope: LdapScope,
        attrs: Vec<&str>,
    ) -> Result<Vec<RawSearchEntry>> {
        self.raw
            .search(base, scope, filter, &attrs, None)
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    pub async fn search_with_controls(
        &mut self,
        base: &str,
        filter: &str,
        scope: LdapScope,
        attrs: Vec<&str>,
        controls: Vec<LdapControl>,
    ) -> Result<Vec<RawSearchEntry>> {
        self.raw
            .search(base, scope, filter, &attrs, Some(&controls))
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    pub async fn paged_search(
        &mut self,
        base: &str,
        filter: &str,
        scope: LdapScope,
        attrs: Vec<&str>,
        extra_controls: Vec<LdapControl>,
        page_size: i32,
    ) -> Result<Vec<RawSearchEntry>> {
        self.raw
            .paged_search(base, scope, filter, &attrs, &extra_controls, page_size)
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    // ── Modify operations ───────────────────────────────────────────

    pub async fn modify_replace(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<&str>,
    ) -> Result<()> {
        let bin_vals: Vec<Vec<u8>> = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        self.raw
            .modify(dn, vec![ModOp::Replace(attr.to_string(), bin_vals)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn modify_replace_bin(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<Vec<u8>>,
    ) -> Result<()> {
        self.raw
            .modify(dn, vec![ModOp::Replace(attr.to_string(), values)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn modify_add_bin(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<Vec<u8>>,
    ) -> Result<()> {
        self.raw
            .modify(dn, vec![ModOp::Add(attr.to_string(), values)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn modify_delete_bin(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<Vec<u8>>,
    ) -> Result<()> {
        self.raw
            .modify(dn, vec![ModOp::Delete(attr.to_string(), values)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn modify_add(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<&str>,
    ) -> Result<()> {
        let bin_vals: Vec<Vec<u8>> = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        self.raw
            .modify(dn, vec![ModOp::Add(attr.to_string(), bin_vals)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn modify_delete(
        &mut self,
        dn: &str,
        attr: &str,
        values: Vec<&str>,
    ) -> Result<()> {
        let bin_vals: Vec<Vec<u8>> = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        self.raw
            .modify(dn, vec![ModOp::Delete(attr.to_string(), bin_vals)], None)
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    // ── Add / Delete objects ────────────────────────────────────────

    pub async fn add_entry(
        &mut self,
        dn: &str,
        attrs: Vec<(&str, Vec<&str>)>,
    ) -> Result<()> {
        let bin_attrs: Vec<(&str, Vec<&[u8]>)> = attrs
            .iter()
            .map(|(k, vs)| (*k, vs.iter().map(|v| v.as_bytes()).collect()))
            .collect();
        self.raw
            .add(dn, &bin_attrs, None)
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    /// Add an object whose attribute values may contain binary data (e.g. the
    /// UTF-16LE `unicodePwd` set when creating a computer or user account).
    pub async fn add_entry_bin(
        &mut self,
        dn: &str,
        attrs: Vec<(&str, Vec<Vec<u8>>)>,
    ) -> Result<()> {
        let bin_attrs: Vec<(&str, Vec<&[u8]>)> = attrs
            .iter()
            .map(|(k, vs)| (*k, vs.iter().map(|v| v.as_slice()).collect()))
            .collect();
        self.raw
            .add(dn, &bin_attrs, None)
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    pub async fn delete_entry(&mut self, dn: &str) -> Result<()> {
        self.raw
            .delete(dn, None)
            .await
            .map_err(|e| RustyAdError::Generic(e))
    }

    // ── Security Descriptor operations ─────────────────────────────

    fn sd_flags_control(flags: u32) -> LdapControl {
        // SDFlagsRequestValue ::= SEQUENCE { Flags INTEGER }
        // OID: 1.2.840.113556.1.4.801
        let value = ber::encode_sequence(&[ber::encode_integer(flags as i64)]);
        LdapControl {
            oid: "1.2.840.113556.1.4.801".to_string(),
            critical: true,
            value: Some(value),
        }
    }

    pub async fn get_sd(
        &mut self,
        target: &str,
        attr: &str,
        control_flag: u32,
    ) -> Result<SecurityDescriptor> {
        let dn = self.dn_resolve(target).await?;
        let control = Self::sd_flags_control(control_flag);
        let entries = self
            .raw
            .search(&dn, LdapScope::Base, "(objectClass=*)", &[attr], Some(&[control]))
            .await
            .map_err(|e| RustyAdError::Generic(e))?;

        for entry in &entries {
            if let Some(vals) = entry.bin_attrs.get(attr) {
                if let Some(raw) = vals.first() {
                    let sd = SecurityDescriptor::from_bytes(raw)?;
                    debug!(
                        "Read SD: {} bytes, {} ACEs in DACL",
                        raw.len(),
                        sd.dacl.as_ref().map(|d| d.aces.len()).unwrap_or(0),
                    );
                    return Ok(sd);
                }
            }
        }

        warn!("No security descriptor returned, creating empty one");
        Ok(SecurityDescriptor::new_empty())
    }

    pub async fn set_sd(
        &mut self,
        target: &str,
        attr: &str,
        sd: &SecurityDescriptor,
        control_flag: u32,
    ) -> Result<()> {
        let dn = self.dn_resolve(target).await?;
        let control = Self::sd_flags_control(control_flag);
        let sd_bytes = sd.to_bytes();
        debug!(
            "Writing SD: {} bytes, {} ACEs in DACL",
            sd_bytes.len(),
            sd.dacl.as_ref().map(|d| d.aces.len()).unwrap_or(0),
        );
        self.raw
            .modify(
                &dn,
                vec![ModOp::Replace(attr.to_string(), vec![sd_bytes])],
                Some(&[control]),
            )
            .await
            .map_err(|e| RustyAdError::Modify(e))
    }

    pub async fn resolve_sid(&mut self, identity: &str) -> Result<String> {
        if identity.to_lowercase().starts_with("s-1-") {
            return Ok(identity.to_string());
        }
        let dn = self.dn_resolve(identity).await?;
        let entries = self
            .raw
            .search(&dn, LdapScope::Base, "(objectClass=*)", &["objectSid"], None)
            .await
            .map_err(|e| RustyAdError::Generic(e))?;

        for entry in &entries {
            if let Some(vals) = entry.bin_attrs.get("objectSid") {
                if let Some(raw) = vals.first() {
                    let sid = crate::formatters::ldap_types::Sid::from_bytes(raw)?;
                    return Ok(sid.to_string());
                }
            }
        }

        Err(RustyAdError::NoResult {
            base: dn,
            filter: "objectSid".to_string(),
        })
    }

    // ── Lifecycle ───────────────────────────────────────────────────

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn is_sealed(&self) -> bool {
        self.raw.is_sealed()
    }

    pub async fn close(&mut self) {
        if self.active {
            let _ = self.raw.unbind().await;
            self.active = false;
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

fn first_attr(entry: &RawSearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .get(name)
        .and_then(|v| v.first())
        .cloned()
}

fn dn_to_domain(dn: &str) -> String {
    dn.split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.to_uppercase().starts_with("DC=") {
                Some(&part[3..])
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn extract_cn_from_cert(cert_der: &[u8]) -> Option<String> {
    // Walk the X.509 certificate DER to find the Subject CN.
    // Certificate = SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    // tbsCertificate = SEQUENCE { [0]version, serialNumber, signature, issuer, validity, subject, ... }
    // subject = SEQUENCE OF SET OF SEQUENCE { OID, value }
    // CN OID = 2.5.4.3 = 55 04 03
    let cn_oid: &[u8] = &[0x55, 0x04, 0x03];

    let content = parse_der_seq(cert_der)?;
    let tbs = parse_der_seq(content)?;

    // Walk tbsCertificate fields to find subject (5th or 6th field depending on version)
    let mut pos = 0;

    // [0] EXPLICIT version is optional — skip if present
    if let Some((0xa0, _, consumed)) = der_tlv_at(tbs, pos) {
        pos += consumed;
    }

    // Now: serialNumber(0), signatureAlgorithm(1), issuer(2), validity(3), subject(4)
    let mut field_idx = 0;
    while pos < tbs.len() {
        let (_, val, consumed) = der_tlv_at(tbs, pos)?;
        if field_idx == 4 {
            return find_cn_in_name(val, cn_oid);
        }
        pos += consumed;
        field_idx += 1;
    }
    None
}

fn find_cn_in_name(name_content: &[u8], cn_oid: &[u8]) -> Option<String> {
    // name_content is already the content of the Name SEQUENCE (tag+len stripped by der_tlv_at)
    // It contains SET OF SEQUENCE { OID, value }
    let mut pos = 0;
    while pos < name_content.len() {
        let (_, set_val, consumed) = der_tlv_at(name_content, pos)?;
        // Each SET contains SEQUENCE { OID, value }
        if let Some(seq_content) = parse_der_seq(set_val) {
            let mut sp = 0;
            if let Some((_, oid_val, oid_consumed)) = der_tlv_at(seq_content, sp) {
                if oid_val == cn_oid {
                    sp += oid_consumed;
                    if let Some((_, val, _)) = der_tlv_at(seq_content, sp) {
                        return String::from_utf8(val.to_vec()).ok();
                    }
                }
            }
        }
        pos += consumed;
    }
    None
}

fn parse_der_seq(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 2 || data[0] != 0x30 {
        return None;
    }
    let (len, hdr) = der_read_len(data, 1)?;
    if data.len() < hdr + len {
        return None;
    }
    Some(&data[hdr..hdr + len])
}

fn der_tlv_at(data: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    if pos >= data.len() {
        return None;
    }
    let slice = &data[pos..];
    if slice.len() < 2 {
        return None;
    }
    let tag = slice[0];
    let (len, hdr) = der_read_len(slice, 1)?;
    if slice.len() < hdr + len {
        return None;
    }
    Some((tag, &slice[hdr..hdr + len], hdr + len))
}

fn der_read_len(data: &[u8], offset: usize) -> Option<(usize, usize)> {
    if offset >= data.len() {
        return None;
    }
    let b = data[offset];
    if b & 0x80 == 0 {
        Some((b as usize, offset + 1))
    } else {
        let n = (b & 0x7f) as usize;
        if data.len() < offset + 1 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[offset + 1 + i] as usize;
        }
        Some((len, offset + 1 + n))
    }
}
