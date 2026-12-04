/// Minimal BER encoder/decoder for LDAP protocol.

// ── Encoding ────────────────────────────────────────────────────────

pub fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else if len < 0x100_0000 {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x84,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

pub fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut buf = vec![tag];
    buf.extend_from_slice(&encode_length(value.len()));
    buf.extend_from_slice(value);
    buf
}

pub fn encode_integer(val: i64) -> Vec<u8> {
    let bytes = integer_bytes(val);
    encode_tlv(0x02, &bytes)
}

pub fn encode_enumerated(val: i64) -> Vec<u8> {
    let bytes = integer_bytes(val);
    encode_tlv(0x0a, &bytes)
}

fn integer_bytes(val: i64) -> Vec<u8> {
    if val == 0 {
        return vec![0];
    }
    let raw = val.to_be_bytes();
    let start = if val > 0 {
        let s = raw.iter().position(|&b| b != 0).unwrap_or(7);
        if raw[s] & 0x80 != 0 { s.saturating_sub(1) } else { s }
    } else {
        let s = raw.iter().position(|&b| b != 0xff).unwrap_or(7);
        if raw[s] & 0x80 == 0 { s.saturating_sub(1) } else { s }
    };
    raw[start..].to_vec()
}

pub fn encode_octet_string(data: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, data)
}

pub fn encode_boolean(val: bool) -> Vec<u8> {
    encode_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

pub fn encode_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let inner: Vec<u8> = items.iter().flat_map(|i| i.iter().copied()).collect();
    encode_tlv(0x30, &inner)
}

pub fn encode_set(items: &[Vec<u8>]) -> Vec<u8> {
    let inner: Vec<u8> = items.iter().flat_map(|i| i.iter().copied()).collect();
    encode_tlv(0x31, &inner)
}

// ── Decoding ────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct BerElement {
    pub tag: u8,
    pub data: Vec<u8>,
}

impl BerElement {
    pub fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    pub fn tag_number(&self) -> u8 {
        self.tag & 0x1f
    }

    pub fn children(&self) -> Result<Vec<BerElement>, String> {
        decode_elements(&self.data)
    }

    pub fn as_integer(&self) -> i64 {
        decode_integer_bytes(&self.data)
    }

    pub fn as_string(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

pub fn decode_element(data: &[u8]) -> Result<(BerElement, usize), String> {
    if data.is_empty() {
        return Err("Empty BER data".into());
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err("Multi-byte BER tags not supported".into());
    }
    let (len, len_size) = decode_ber_length(&data[1..])?;
    let total = 1 + len_size + len;
    if data.len() < total {
        return Err(format!(
            "BER truncated: need {} bytes, have {}",
            total,
            data.len()
        ));
    }
    let content = data[1 + len_size..total].to_vec();
    Ok((BerElement { tag, data: content }, total))
}

pub fn decode_elements(data: &[u8]) -> Result<Vec<BerElement>, String> {
    let mut pos = 0;
    let mut elements = Vec::new();
    while pos < data.len() {
        let (elem, consumed) = decode_element(&data[pos..])?;
        pos += consumed;
        elements.push(elem);
    }
    Ok(elements)
}

fn decode_ber_length(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("No length byte".into());
    }
    if data[0] < 0x80 {
        Ok((data[0] as usize, 1))
    } else if data[0] == 0x80 {
        Err("Indefinite BER length not supported".into())
    } else {
        let num = (data[0] & 0x7f) as usize;
        if data.len() < 1 + num {
            return Err("Truncated BER length".into());
        }
        let mut len = 0usize;
        for i in 0..num {
            len = (len << 8) | data[1 + i] as usize;
        }
        Ok((len, 1 + num))
    }
}

fn decode_integer_bytes(data: &[u8]) -> i64 {
    if data.is_empty() {
        return 0;
    }
    let negative = data[0] & 0x80 != 0;
    let mut val: i64 = if negative { -1 } else { 0 };
    for &b in data {
        val = (val << 8) | b as i64;
    }
    val
}

/// Read one complete BER TLV from a byte slice, returning raw bytes (tag+length+value).
pub fn read_ber_raw(data: &[u8]) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("Empty data".into());
    }
    let (len, len_size) = decode_ber_length(&data[1..])?;
    Ok((1 + len_size + len, 1 + len_size))
}

// ── LDAP filter encoding ────────────────────────────────────────────

pub fn encode_ldap_filter(filter: &str) -> Result<Vec<u8>, String> {
    let (encoded, rest) = parse_filter(filter.trim())?;
    if !rest.trim().is_empty() {
        return Err(format!("Trailing data after filter: '{}'", rest));
    }
    Ok(encoded)
}

fn parse_filter(input: &str) -> Result<(Vec<u8>, &str), String> {
    let input = input.trim();
    if !input.starts_with('(') {
        return Err(format!("Filter must start with '(', got: '{}'", input));
    }
    let inner = &input[1..];

    if inner.starts_with('&') {
        parse_compound_filter(0xa0, &inner[1..])
    } else if inner.starts_with('|') {
        parse_compound_filter(0xa1, &inner[1..])
    } else if inner.starts_with('!') {
        let (sub, rest) = parse_filter(&inner[1..])?;
        let rest = rest.trim();
        if !rest.starts_with(')') {
            return Err("Missing ')' after NOT filter".into());
        }
        Ok((encode_tlv(0xa2, &sub), &rest[1..]))
    } else {
        parse_item_filter(inner)
    }
}

fn parse_compound_filter(tag: u8, input: &str) -> Result<(Vec<u8>, &str), String> {
    let mut children = Vec::new();
    let mut rest = input.trim();
    while rest.starts_with('(') {
        let (child, r) = parse_filter(rest)?;
        children.push(child);
        rest = r.trim();
    }
    if !rest.starts_with(')') {
        return Err(format!("Missing ')' in compound filter, got: '{}'", rest));
    }
    let inner: Vec<u8> = children.into_iter().flatten().collect();
    Ok((encode_tlv(tag, &inner), &rest[1..]))
}

fn parse_item_filter(input: &str) -> Result<(Vec<u8>, &str), String> {
    // Find the closing ')' — handle nested parens in extensible match
    let close = find_close_paren(input)?;
    let item = &input[..close];
    let rest = &input[close + 1..];

    if let Some(pos) = item.find(">=") {
        let attr = &item[..pos];
        let val = &item[pos + 2..];
        let encoded = encode_tlv(
            0xa5,
            &[encode_octet_string(attr.as_bytes()), encode_octet_string(&decode_filter_value(val))].concat(),
        );
        return Ok((encoded, rest));
    }
    if let Some(pos) = item.find("<=") {
        let attr = &item[..pos];
        let val = &item[pos + 2..];
        let encoded = encode_tlv(
            0xa6,
            &[encode_octet_string(attr.as_bytes()), encode_octet_string(&decode_filter_value(val))].concat(),
        );
        return Ok((encoded, rest));
    }
    if let Some(pos) = item.find("~=") {
        let attr = &item[..pos];
        let val = &item[pos + 2..];
        let encoded = encode_tlv(
            0xa8,
            &[encode_octet_string(attr.as_bytes()), encode_octet_string(&decode_filter_value(val))].concat(),
        );
        return Ok((encoded, rest));
    }

    // Must be '='
    let eq_pos = item.find('=').ok_or_else(|| format!("No operator in filter item: '{}'", item))?;
    let attr = &item[..eq_pos];
    let val = &item[eq_pos + 1..];

    if val == "*" {
        // Present filter
        return Ok((encode_tlv(0x87, attr.as_bytes()), rest));
    }

    if val.contains('*') {
        // Substring filter
        let parts: Vec<&str> = val.split('*').collect();
        let mut sub_elements = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            let decoded = decode_filter_value(part);
            let tag = if i == 0 {
                0x80 // initial
            } else if i == parts.len() - 1 {
                0x82 // final
            } else {
                0x81 // any
            };
            sub_elements.push(encode_tlv(tag, &decoded));
        }
        let subs_seq: Vec<u8> = sub_elements.into_iter().flatten().collect();
        let inner = [encode_octet_string(attr.as_bytes()), encode_tlv(0x30, &subs_seq)].concat();
        return Ok((encode_tlv(0xa4, &inner), rest));
    }

    // Equality match
    let encoded = encode_tlv(
        0xa3,
        &[encode_octet_string(attr.as_bytes()), encode_octet_string(&decode_filter_value(val))].concat(),
    );
    Ok((encoded, rest))
}

fn find_close_paren(input: &str) -> Result<usize, String> {
    // Simple: find the first unescaped ')'
    for (i, c) in input.char_indices() {
        if c == ')' {
            return Ok(i);
        }
    }
    Err(format!("No closing ')' in filter item: '{}'", input))
}

fn decode_filter_value(val: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let bytes = val.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&val[i + 1..i + 3], 16) {
                result.push(byte);
                i += 3;
                continue;
            }
        }
        result.push(bytes[i]);
        i += 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_integer() {
        assert_eq!(encode_integer(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(encode_integer(3), vec![0x02, 0x01, 0x03]);
        assert_eq!(encode_integer(128), vec![0x02, 0x02, 0x00, 0x80]);
    }

    #[test]
    fn test_filter_present() {
        let encoded = encode_ldap_filter("(objectClass=*)").unwrap();
        assert_eq!(encoded[0], 0x87); // present tag
    }

    #[test]
    fn test_filter_equality() {
        let encoded = encode_ldap_filter("(cn=test)").unwrap();
        assert_eq!(encoded[0], 0xa3); // equalityMatch tag
    }

    #[test]
    fn test_filter_and() {
        let encoded = encode_ldap_filter("(&(a=b)(c=d))").unwrap();
        assert_eq!(encoded[0], 0xa0); // AND tag
    }
}
