use crate::commands::Cli;
use crate::config::Config;
use crate::errors::Result;
use crate::network::AdLdapClient;

pub struct ConnectionHandler {
    pub conf: Config,
    ldap: Option<AdLdapClient>,
}

impl ConnectionHandler {
    pub fn from_cli(cli: &Cli) -> Result<Self> {
        let conf = Config::from_cli(cli)?;
        Ok(Self { conf, ldap: None })
    }

    pub fn from_config(conf: Config) -> Self {
        Self { conf, ldap: None }
    }

    pub async fn ldap(&mut self) -> Result<&mut AdLdapClient> {
        if self.ldap.is_none() || !self.ldap.as_ref().unwrap().is_active() {
            let client = AdLdapClient::connect(&self.conf).await?;
            self.ldap = Some(client);
        }
        Ok(self.ldap.as_mut().unwrap())
    }

    pub async fn close(&mut self) {
        if let Some(ref mut ldap) = self.ldap {
            ldap.close().await;
            self.ldap = None;
        }
    }

    pub fn copy_with(&self, overrides: ConfigOverrides) -> Self {
        let mut new_conf = self.conf.clone();
        if let Some(scheme) = overrides.scheme {
            new_conf.scheme = scheme;
        }
        if let Some(host) = overrides.host {
            new_conf.host = host;
        }
        if let Some(dc_ip) = overrides.dc_ip {
            new_conf.dc_ip = dc_ip;
        }
        Self::from_config(new_conf)
    }
}

#[derive(Default)]
pub struct ConfigOverrides {
    pub scheme: Option<crate::config::Scheme>,
    pub host: Option<String>,
    pub dc_ip: Option<String>,
}
