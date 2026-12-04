//! MIT ccache v4 parser.
//! Ported from RustHound-CE (self-contained, no external crate).

use tracing::trace;

pub struct CcachePrincipal {
    pub name_type: u32,
    pub realm: Vec<u8>,
    pub components: Vec<Vec<u8>>,
}

pub struct CcacheCred {
    pub server: CcachePrincipal,
    pub client: CcachePrincipal,
    pub key_type: u16,
    pub key: Vec<u8>,
    pub ticket: Vec<u8>,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos + n;
        if end > self.b.len() {
            return Err(format!("ccache truncated at offset {}", self.pos));
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn data(&mut self) -> Result<Vec<u8>, String> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn principal(&mut self) -> Result<CcachePrincipal, String> {
        let name_type = self.u32()?;
        let num = self.u32()? as usize;
        let realm = self.data()?;
        let mut components = Vec::with_capacity(num);
        for _ in 0..num {
            components.push(self.data()?);
        }
        Ok(CcachePrincipal {
            name_type,
            realm,
            components,
        })
    }
}

pub fn parse_ccache(bytes: &[u8]) -> Result<Vec<CcacheCred>, String> {
    let mut r = Reader::new(bytes);
    let version = r.u16()?;
    if version != 0x0504 {
        return Err(format!(
            "unsupported ccache version {:#06x} (need v4 0x0504)",
            version
        ));
    }
    trace!("ccache v4 header ok");
    let hlen = r.u16()? as usize;
    r.take(hlen)?;
    let _default = r.principal()?;

    let mut creds = Vec::new();
    while r.pos < bytes.len() {
        let client = r.principal()?;
        let server = r.principal()?;
        let key_type = r.u16()?;
        let _etype = r.u16()?;
        let klen = r.u16()? as usize;
        let key = r.take(klen)?.to_vec();
        // times: authtime, starttime, endtime, renew_till
        let _ = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let _is_skey = r.u8()?;
        let _tktflags = r.u32()?;
        // addresses
        let na = r.u32()? as usize;
        for _ in 0..na {
            let _t = r.u16()?;
            let _ = r.data()?;
        }
        // authdata
        let nad = r.u32()? as usize;
        for _ in 0..nad {
            let _t = r.u16()?;
            let _ = r.data()?;
        }
        let ticket = r.data()?;
        let _second = r.data()?;

        trace!(
            "ccache cred: server={}",
            server
                .components
                .iter()
                .map(|c| String::from_utf8_lossy(c).to_string())
                .collect::<Vec<_>>()
                .join("/")
        );
        creds.push(CcacheCred {
            server,
            client,
            key_type,
            key,
            ticket,
        });
    }
    Ok(creds)
}

pub fn find_tgt(creds: &[CcacheCred]) -> Option<&CcacheCred> {
    creds.iter().find(|c| {
        c.server
            .components
            .first()
            .map(|c0| c0.eq_ignore_ascii_case(b"krbtgt"))
            .unwrap_or(false)
    })
}

pub fn find_service_ticket<'a>(creds: &'a [CcacheCred], spn: &str) -> Option<&'a CcacheCred> {
    let parts: Vec<&str> = spn.split('/').collect();
    creds.iter().find(|c| {
        if c.server.components.len() != parts.len() {
            return false;
        }
        c.server
            .components
            .iter()
            .zip(parts.iter())
            .all(|(comp, part)| comp.eq_ignore_ascii_case(part.as_bytes()))
    })
}
