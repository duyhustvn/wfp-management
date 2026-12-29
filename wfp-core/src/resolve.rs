use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows_sys::core::GUID;

/// Canonical comparable GUID representation (since `windows_sys::core::GUID`
/// does not derive `PartialEq`, `Eq`, `Hash`, or `Display`).
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct GuidKey(pub u32, pub u16, pub u16, pub [u8; 8]);

impl From<GUID> for GuidKey {
    fn from(g: GUID) -> Self {
        Self(g.data1, g.data2, g.data3, g.data4)
    }
}

impl From<GuidKey> for GUID {
    fn from(g: GuidKey) -> Self {
        GUID {
            data1: g.0,
            data2: g.1,
            data3: g.2,
            data4: g.3,
        }
    }
}

impl GuidKey {
    /// Parses `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` or without braces.
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        let inner = trimmed
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(trimmed);

        let parts: Vec<&str> = inner.split('-').collect();
        if parts.len() != 5
            || parts[0].len() != 8
            || parts[1].len() != 4
            || parts[2].len() != 4
            || parts[3].len() != 4
            || parts[4].len() != 12
        {
            return Err(format!("GUID không đúng định dạng: '{}'", input));
        }

        let d1 = u32::from_str_radix(parts[0], 16)
            .map_err(|_| format!("GUID không hợp lệ: '{}'", input))?;
        let d2 = u16::from_str_radix(parts[1], 16)
            .map_err(|_| format!("GUID không hợp lệ: '{}'", input))?;
        let d3 = u16::from_str_radix(parts[2], 16)
            .map_err(|_| format!("GUID không hợp lệ: '{}'", input))?;

        let tail = format!("{}{}", parts[3], parts[4]);
        let mut d4 = [0u8; 8];
        for (i, byte) in d4.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("GUID không hợp lệ: '{}'", input))?;
        }

        Ok(Self(d1, d2, d3, d4))
    }
}

impl fmt::Display for GuidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.3;
        write!(
            f,
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.0, self.1, self.2, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

/// Maps Windows NT kernel device paths (e.g. `\device\harddiskvolume3\windows\...`)
/// into familiar DOS drive paths (`C:\windows\...`).
#[derive(Debug, Clone, Default)]
pub struct NtPathMapper {
    /// Stored as `(lowercase_nt_prefix, drive_prefix)` sorted by longest prefix first.
    mappings: Vec<(String, String)>,
}

impl NtPathMapper {
    /// Builds a mapper from an explicit list of `(drive_letter_colon, nt_device_path)` pairs.
    pub fn from_pairs<I, D, N>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (D, N)>,
        D: Into<String>,
        N: Into<String>,
    {
        let mut mappings: Vec<(String, String)> = pairs
            .into_iter()
            .filter_map(|(drive, nt)| {
                let drive = drive.into().trim().trim_end_matches('\\').to_string();
                let nt = nt.into().trim().trim_end_matches('\\').to_lowercase();
                if drive.is_empty() || nt.is_empty() {
                    None
                } else {
                    Some((nt, drive))
                }
            })
            .collect();
        // Sort longest NT prefix first so `\device\harddiskvolume10` matches before `\device\harddiskvolume1`!
        mappings.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Self { mappings }
    }

    /// Queries Windows `QueryDosDeviceW` for `A:`..=`Z:`.
    pub fn from_system() -> Self {
        let pairs = crate::win32::query_dos_drive_mappings();
        Self::from_pairs(pairs)
    }

    pub fn mappings(&self) -> &[(String, String)] {
        &self.mappings
    }

    /// Converts `\device\harddiskvolume3\path\app.exe` -> `C:\path\app.exe`.
    /// Returns the original string unchanged if no drive prefix matches.
    pub fn nt_to_dos(&self, nt_path: &str) -> String {
        let lower = nt_path.to_lowercase();
        for (nt_prefix, drive) in &self.mappings {
            if lower == *nt_prefix {
                return format!("{}\\", drive);
            }
            if lower.starts_with(nt_prefix) {
                let rest = &nt_path[nt_prefix.len()..];
                if rest.starts_with('\\') {
                    return format!("{}{}", drive, rest);
                }
            }
        }
        nt_path.to_string()
    }
}

pub fn format_ipv4_mask(addr: u32, mask: u32) -> String {
    let ip = Ipv4Addr::from(addr);
    if mask.leading_ones() + mask.trailing_zeros() == 32 {
        format!("{}/{}", ip, mask.leading_ones())
    } else {
        format!("{}/{}", ip, Ipv4Addr::from(mask))
    }
}

pub fn parse_ipv4_cidr(input: &str) -> Result<(u32, u32), String> {
    let trimmed = input.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("Địa chỉ IPv4 không hợp lệ: '{}'", ip_str))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| format!("Prefix IPv4 không hợp lệ: '{}'", prefix_str))?;
        if prefix > 32 {
            return Err(format!("Prefix IPv4 phải từ 0 đến 32 (nhận: {})", prefix));
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok((u32::from(ip), mask))
    } else {
        let ip: Ipv4Addr = trimmed
            .parse()
            .map_err(|_| format!("Địa chỉ IPv4 không hợp lệ: '{}'", trimmed))?;
        Ok((u32::from(ip), u32::MAX))
    }
}

pub fn parse_ipv6_cidr(input: &str) -> Result<([u8; 16], u8), String> {
    let trimmed = input.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("Địa chỉ IPv6 không hợp lệ: '{}'", ip_str))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| format!("Prefix IPv6 không hợp lệ: '{}'", prefix_str))?;
        if prefix > 128 {
            return Err(format!("Prefix IPv6 phải từ 0 đến 128 (nhận: {})", prefix));
        }
        Ok((ip.octets(), prefix))
    } else {
        let ip: Ipv6Addr = trimmed
            .parse()
            .map_err(|_| format!("Địa chỉ IPv6 không hợp lệ: '{}'", trimmed))?;
        Ok((ip.octets(), 128))
    }
}

pub fn format_ipv6_mask(addr: [u8; 16], prefix_len: u8) -> String {
    format!("{}/{}", Ipv6Addr::from(addr), prefix_len)
}

pub fn format_ip_protocol(proto: u8) -> String {
    let name = match proto {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        _ => return proto.to_string(),
    };
    format!("{} ({})", proto, name)
}

pub fn decode_utf16le_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while u16s.last() == Some(&0) {
        u16s.pop();
    }
    Some(String::from_utf16_lossy(&u16s))
}

pub fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.is_empty() {
        return "<empty blob>".to_string();
    }
    let preview_len = bytes.len().min(max_bytes);
    let mut s = String::from("0x");
    for b in &bytes[..preview_len] {
        s.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > preview_len {
        s.push_str(&format!("... ({} bytes)", bytes.len()));
    }
    s
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip_with_and_without_braces() {
        let g = GuidKey::parse("{9ce21f54-6b27-441d-9a56-ac9d2a890ca1}").unwrap();
        assert_eq!(g.to_string(), "{9ce21f54-6b27-441d-9a56-ac9d2a890ca1}");

        let g2 = GuidKey::parse("9CE21F54-6B27-441D-9A56-AC9D2A890CA1").unwrap();
        assert_eq!(g, g2);

        let win_guid: GUID = g.into();
        assert_eq!(GuidKey::from(win_guid), g);
    }

    #[test]
    fn guid_parse_rejects_invalid_strings() {
        assert!(GuidKey::parse("not-a-guid").is_err());
        assert!(GuidKey::parse("{9ce21f54-6b27-441d-9a56-ac9d2a890ca}").is_err());
        assert!(GuidKey::parse("{zzzzzzzz-6b27-441d-9a56-ac9d2a890ca1}").is_err());
    }

    #[test]
    fn nt_path_mapper_resolves_longest_prefix_and_case_insensitive() {
        let mapper = NtPathMapper::from_pairs([
            ("C:", r"\Device\HarddiskVolume1"),
            ("D:", r"\Device\HarddiskVolume10"),
        ]);

        // Must match HarddiskVolume10 -> D:, NOT HarddiskVolume1!
        assert_eq!(
            mapper.nt_to_dos(r"\device\harddiskvolume10\Games\game.exe"),
            r"D:\Games\game.exe"
        );
        assert_eq!(
            mapper.nt_to_dos(r"\DEVICE\HARDDISKVOLUME1\Windows\System32\svchost.exe"),
            r"C:\Windows\System32\svchost.exe"
        );
        // Must NOT match HarddiskVolume12 against HarddiskVolume1 (boundary check on `\`)
        assert_eq!(
            mapper.nt_to_dos(r"\device\harddiskvolume12\foo.exe"),
            r"\device\harddiskvolume12\foo.exe"
        );
        // Exact volume root
        assert_eq!(mapper.nt_to_dos(r"\Device\HarddiskVolume1"), r"C:\");
    }

    #[test]
    fn ipv4_cidr_parse_and_format() {
        assert_eq!(parse_ipv4_cidr("192.168.1.0/24").unwrap(), (0xC0A80100, 0xFFFFFF00));
        assert_eq!(parse_ipv4_cidr("1.1.1.1").unwrap(), (0x01010101, 0xFFFFFFFF));
        assert_eq!(parse_ipv4_cidr("0.0.0.0/0").unwrap(), (0, 0));
        assert!(parse_ipv4_cidr("10.0.0.1/33").is_err());
        assert!(parse_ipv4_cidr("999.0.0.1").is_err());

        assert_eq!(format_ipv4_mask(0xC0A80100, 0xFFFFFF00), "192.168.1.0/24");
        assert_eq!(format_ipv4_mask(0x7F000001, 0xFFFFFFFF), "127.0.0.1/32");
        assert_eq!(format_ipv4_mask(0x0A000001, 0xFF00FF00), "10.0.0.1/255.0.255.0");
    }

    #[test]
    fn ipv6_cidr_parse_and_format() {
        let (addr, prefix) = parse_ipv6_cidr("2001:db8::/32").unwrap();
        assert_eq!(prefix, 32);
        assert_eq!(format_ipv6_mask(addr, prefix), "2001:db8::/32");

        let (lo, p_lo) = parse_ipv6_cidr("::1").unwrap();
        assert_eq!(p_lo, 128);
        assert_eq!(format_ipv6_mask(lo, p_lo), "::1/128");

        assert!(parse_ipv6_cidr("::1/129").is_err());
        assert!(parse_ipv6_cidr("not_ipv6").is_err());
    }

    #[test]
    fn protocol_formatting() {
        assert_eq!(format_ip_protocol(6), "6 (TCP)");
        assert_eq!(format_ip_protocol(17), "17 (UDP)");
        assert_eq!(format_ip_protocol(1), "1 (ICMP)");
        assert_eq!(format_ip_protocol(58), "58 (ICMPv6)");
        assert_eq!(format_ip_protocol(132), "132");
    }

    #[test]
    fn utf16le_and_hex_blob_helpers() {
        let text = r"\device\app.exe";
        let mut bytes = Vec::new();
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        assert_eq!(decode_utf16le_bytes(&bytes).as_deref(), Some(text));
        assert_eq!(decode_utf16le_bytes(&[1]), None);
        assert_eq!(decode_utf16le_bytes(&[1, 2, 3]), None);

        assert_eq!(format_hex_preview(&[], 8), "<empty blob>");
        assert_eq!(format_hex_preview(&[0xDE, 0xAD, 0xBE, 0xEF], 8), "0xdeadbeef");
        assert_eq!(
            format_hex_preview(&[0x01, 0x02, 0x03, 0x04], 2),
            "0x0102... (4 bytes)"
        );
    }

    #[test]
    fn json_and_csv_escaping() {
        assert_eq!(json_escape("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        assert_eq!(json_escape("\x01"), "\"\\u0001\"");
        assert_eq!(csv_escape("simple"), "simple");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
