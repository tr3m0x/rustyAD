use thiserror::Error;

#[derive(Error, Debug)]
pub enum RustyAdError {
    #[error("LDAP error: {0}")]
    Ldap(String),

    #[error("No results found for filter '{filter}' in base '{base}'")]
    NoResult { base: String, filter: String },

    #[error("Too many results for filter '{filter}' in base '{base}'")]
    TooManyResults { base: String, filter: String },

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("Connection failed: {0}")]
    Connection(String),

    #[error("DNS resolution failed for host '{host}'")]
    DnsResolution { host: String },

    #[error("Binary parsing error: {0}")]
    Parse(String),

    #[error("Modify operation failed: {0}")]
    Modify(String),

    #[error("Insufficient permissions: {0}")]
    Permission(String),

    #[error("{0}")]
    Generic(String),
}

pub type Result<T> = std::result::Result<T, RustyAdError>;
