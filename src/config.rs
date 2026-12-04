use std::net::ToSocketAddrs;

use crate::commands::Cli;
use crate::errors::{Result, RustyAdError};

#[derive(Debug, Clone)]
pub struct Config {
    pub scheme: Scheme,
    pub host: String,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub lmhash: String,
    pub nthash: String,
    pub kerberos: bool,
    pub ccache_path: Option<String>,
    pub certificate: Option<CertConfig>,
    pub dc_ip: String,
    pub dns: Option<String>,
    pub timeout: u64,
    pub format: CredentialFormat,
    pub secure_level: u8,
}

#[derive(Debug, Clone)]
pub struct CertConfig {
    pub cert_path: String,
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Ldap,
    Ldaps,
    Gc,
    GcSsl,
}

impl Scheme {
    pub fn default_port(&self) -> u16 {
        match self {
            Scheme::Ldap => 389,
            Scheme::Ldaps => 636,
            Scheme::Gc => 3268,
            Scheme::GcSsl => 3269,
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Scheme::Ldaps | Scheme::GcSsl)
    }

    pub fn from_port(port: u16) -> Option<Self> {
        match port {
            389 => Some(Scheme::Ldap),
            636 => Some(Scheme::Ldaps),
            3268 => Some(Scheme::Gc),
            3269 => Some(Scheme::GcSsl),
            _ => None,
        }
    }
}

impl std::fmt::Display for Scheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Scheme::Ldap => write!(f, "ldap"),
            Scheme::Ldaps => write!(f, "ldaps"),
            Scheme::Gc => write!(f, "gc"),
            Scheme::GcSsl => write!(f, "gc-ssl"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CredentialFormat {
    #[default]
    Default,
    Base64,
    Hex,
    Aes,
    Rc4,
}

impl Config {
    pub fn from_cli(cli: &Cli) -> Result<Self> {
        let scheme = if cli.gc {
            Scheme::Gc
        } else if cli.secure > 0 {
            Scheme::Ldaps
        } else {
            Scheme::Ldap
        };

        let dc_ip = match &cli.dc_ip {
            Some(ip) => ip.clone(),
            None => resolve_host(&cli.host)?,
        };

        let format = match cli.format.as_str() {
            "b64" => CredentialFormat::Base64,
            "hex" => CredentialFormat::Hex,
            "aes" => CredentialFormat::Aes,
            "rc4" => CredentialFormat::Rc4,
            _ => CredentialFormat::Default,
        };

        let (lmhash, nthash, password) =
            parse_password_or_hash(cli.password.as_deref().unwrap_or(""));

        let certificate = cli.certificate.as_ref().map(|cert_str| {
            if let Some((key, cert)) = cert_str.split_once(':') {
                CertConfig {
                    cert_path: cert.to_string(),
                    key_path: Some(key.to_string()),
                }
            } else {
                CertConfig {
                    cert_path: cert_str.to_string(),
                    key_path: None,
                }
            }
        });

        Ok(Config {
            scheme,
            host: cli.host.clone(),
            domain: cli.domain.clone().unwrap_or_default(),
            username: cli.username.clone().unwrap_or_default(),
            password,
            lmhash,
            nthash,
            kerberos: cli.kerberos.is_some(),
            ccache_path: cli.kerberos.as_ref().and_then(|args| {
                args.iter()
                    .find_map(|a| a.strip_prefix("ccache=").map(String::from))
                    .or_else(|| std::env::var("KRB5CCNAME").ok().map(|v| v.trim_start_matches("FILE:").to_string()))
            }),
            certificate,
            dc_ip,
            dns: cli.dns.clone(),
            timeout: cli.timeout.unwrap_or(0),
            format,
            secure_level: cli.secure,
        })
    }

    pub fn ldap_url(&self) -> String {
        let scheme = if self.scheme.is_tls() {
            "ldaps"
        } else {
            "ldap"
        };
        format!("{}://{}:{}", scheme, self.dc_ip, self.scheme.default_port())
    }
}

fn resolve_host(host: &str) -> Result<String> {
    let addr = format!("{}:389", host);
    addr.to_socket_addrs()
        .map_err(|_| RustyAdError::DnsResolution {
            host: host.to_string(),
        })?
        .next()
        .map(|a| a.ip().to_string())
        .ok_or_else(|| RustyAdError::DnsResolution {
            host: host.to_string(),
        })
}

fn parse_password_or_hash(password: &str) -> (String, String, String) {
    let default_lm = "aad3b435b51404eeaad3b435b51404ee".to_string();

    if let Some((lm_maybe, nt_maybe)) = password.split_once(':') {
        if nt_maybe.len() == 32 && nt_maybe.chars().all(|c| c.is_ascii_hexdigit()) {
            if lm_maybe.is_empty() {
                return (
                    default_lm.clone(),
                    nt_maybe.to_string(),
                    format!("{}:{}", default_lm, nt_maybe),
                );
            }
            if lm_maybe.len() == 32 && lm_maybe.chars().all(|c| c.is_ascii_hexdigit()) {
                return (
                    lm_maybe.to_string(),
                    nt_maybe.to_string(),
                    format!("{}:{}", lm_maybe, nt_maybe),
                );
            }
        }
    }

    (default_lm, String::new(), password.to_string())
}
