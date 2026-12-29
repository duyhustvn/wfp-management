use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AceEntry {
    pub ace_type: String,
    pub trustee_sid: String,
    pub trustee_name: String,
    pub rights_mask: u32,
    pub rights_summary: Vec<String>,
    pub raw_ace: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecurityDescriptorInfo {
    pub target_kind: String,
    pub target_key: String,
    pub sddl: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub dacl_present: bool,
    pub dacl_protected: bool,
    pub aces: Vec<AceEntry>,
    pub admin_can_modify: Option<bool>,
    pub summary_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleAclBundle {
    pub filter_key: String,
    pub filter_acl: Result<SecurityDescriptorInfo, String>,
    pub sublayer_acl: Option<Result<SecurityDescriptorInfo, String>>,
    pub provider_acl: Option<Result<SecurityDescriptorInfo, String>>,
}

/// Parses a Windows SDDL string into human-readable owner, group, DACL ACEs,
/// and a quick security verdict for Parental Control / WFP analysis.
pub fn parse_sddl(
    target_kind: impl Into<String>,
    target_key: impl Into<String>,
    sddl: &str,
) -> SecurityDescriptorInfo {
    let s = sddl.trim();
    let mut owner: Option<String> = None;
    let mut group: Option<String> = None;
    let mut dacl_present = false;
    let mut dacl_protected = false;
    let mut aces = Vec::new();

    if let Some(val) = extract_sddl_section(s, "O:") {
        if !val.is_empty() {
            owner = Some(format_trustee_display(val));
        }
    }
    if let Some(val) = extract_sddl_section(s, "G:") {
        if !val.is_empty() {
            group = Some(format_trustee_display(val));
        }
    }
    if let Some(dacl_str) = extract_sddl_section(s, "D:") {
        dacl_present = true;
        // Control flags appear before the first '('
        let first_paren = dacl_str.find('(').unwrap_or(dacl_str.len());
        let flags_part = &dacl_str[..first_paren];
        if flags_part.contains('P') {
            dacl_protected = true;
        }
        let mut rest = &dacl_str[first_paren..];
        while let Some(start) = rest.find('(') {
            let after_start = &rest[start + 1..];
            let Some(end) = after_start.find(')') else {
                break;
            };
            let raw_inner = &after_start[..end];
            aces.push(parse_single_ace(raw_inner));
            rest = &after_start[end + 1..];
        }
    }

    let (admin_can_modify, summary_label) = evaluate_acl_protection(dacl_present, &aces);

    SecurityDescriptorInfo {
        target_kind: target_kind.into(),
        target_key: target_key.into(),
        sddl: s.to_string(),
        owner,
        group,
        dacl_present,
        dacl_protected,
        aces,
        admin_can_modify,
        summary_label,
    }
}

fn extract_sddl_section<'a>(sddl: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = sddl.as_bytes();
    let mut idx = 0usize;
    let mut in_paren = false;
    while idx < bytes.len() {
        let ch = bytes[idx] as char;
        if ch == '(' {
            in_paren = true;
        } else if ch == ')' {
            in_paren = false;
        } else if !in_paren && sddl[idx..].starts_with(prefix) {
            // Ensure we're at start of string or right after a section boundary (not inside a GUID/SID).
            let at_boundary = idx == 0
                || bytes[idx - 1] == b')'
                || sddl[..idx].ends_with("O:")
                || !((bytes[idx - 1] as char).is_ascii_alphanumeric());
            if at_boundary || prefix == "O:" || prefix == "G:" || prefix == "D:" {
                let start = idx + prefix.len();
                let mut end = start;
                let mut inner_paren = false;
                while end < bytes.len() {
                    let c = bytes[end] as char;
                    if c == '(' {
                        inner_paren = true;
                    } else if c == ')' {
                        inner_paren = false;
                    } else if !inner_paren
                        && (sddl[end..].starts_with("O:")
                            || sddl[end..].starts_with("G:")
                            || sddl[end..].starts_with("D:")
                            || sddl[end..].starts_with("S:"))
                    {
                        break;
                    }
                    end += 1;
                }
                return Some(&sddl[start..end]);
            }
        }
        idx += 1;
    }
    None
}

fn parse_single_ace(raw_inner: &str) -> AceEntry {
    // SDDL ACE format: (ace_type;ace_flags;rights;object_guid;inherit_object_guid;account_sid)
    let parts: Vec<&str> = raw_inner.split(';').collect();
    let ace_type_code = parts.first().copied().unwrap_or("");
    let rights_str = parts.get(2).copied().unwrap_or("");
    let sid = parts.get(5).copied().unwrap_or("").trim();

    let ace_type = match ace_type_code {
        "A" | "OA" => "ALLOW",
        "D" | "OD" => "DENY",
        "AU" | "OU" => "AUDIT",
        "AL" | "OL" => "ALARM",
        other => other,
    }
    .to_string();

    let (rights_mask, rights_summary) = decode_sddl_rights(rights_str);
    let trustee_name = resolve_well_known_sid(sid)
        .map(str::to_string)
        .unwrap_or_else(|| sid.to_string());

    AceEntry {
        ace_type,
        trustee_sid: sid.to_string(),
        trustee_name,
        rights_mask,
        rights_summary,
        raw_ace: format!("({})", raw_inner),
    }
}

fn format_trustee_display(sid: &str) -> String {
    let trimmed = sid.trim();
    match resolve_well_known_sid(trimmed) {
        Some(name) => format!("{} ({})", name, trimmed),
        None => trimmed.to_string(),
    }
}

pub fn resolve_well_known_sid(sid: &str) -> Option<&'static str> {
    match sid {
        "SY" => Some("NT AUTHORITY\\SYSTEM"),
        "BA" => Some("BUILTIN\\Administrators"),
        "BU" => Some("BUILTIN\\Users"),
        "WD" => Some("Everyone"),
        "AU" => Some("Authenticated Users"),
        "IU" => Some("INTERACTIVE"),
        "LS" => Some("LOCAL SERVICE"),
        "NS" => Some("NETWORK SERVICE"),
        "CO" => Some("CREATOR OWNER"),
        "OW" => Some("OWNER RIGHTS"),
        "LA" => Some("Local Administrator"),
        "LG" => Some("Local Guest"),
        "BG" => Some("BUILTIN\\Guests"),
        "BO" => Some("Backup Operators"),
        "PU" => Some("Power Users"),
        "NO" => Some("Network Config Operators"),
        "S-1-5-18" => Some("NT AUTHORITY\\SYSTEM"),
        "S-1-5-19" => Some("LOCAL SERVICE"),
        "S-1-5-20" => Some("NETWORK SERVICE"),
        "S-1-5-32-544" => Some("BUILTIN\\Administrators"),
        "S-1-5-32-545" => Some("BUILTIN\\Users"),
        "S-1-5-11" => Some("Authenticated Users"),
        "S-1-1-0" => Some("Everyone"),
        _ => None,
    }
}

fn decode_sddl_rights(rights_str: &str) -> (u32, Vec<String>) {
    let r = rights_str.trim();
    if r.is_empty() {
        return (0, vec!["<trống>".into()]);
    }

    // Hex mask form (e.g. 0x10000000 or 0x1f00ff)
    if let Some(hex) = r.strip_prefix("0x").or_else(|| r.strip_prefix("0X")) {
        if let Ok(mask) = u32::from_str_radix(hex, 16) {
            return (mask, describe_rights_mask(mask));
        }
    }

    // Two-letter SDDL symbolic tokens (e.g. "GAGX" or "SDDTRC")
    let mut mask = 0u32;
    let mut labels = Vec::new();
    let chars: Vec<char> = r.chars().collect();
    let mut i = 0;
    while i + 1 < chars.len() {
        let tok: String = chars[i..i + 2].iter().collect();
        let (bit, label) = match tok.as_str() {
            "GA" => (0x1000_0000, "Full Control (GA)"),
            "GR" => (0x8000_0000, "Read (GR)"),
            "GW" => (0x4000_0000, "Write (GW)"),
            "GX" => (0x2000_0000, "Execute (GX)"),
            "SD" => (0x0001_0000, "Delete (SD)"),
            "RC" => (0x0002_0000, "Read Control (RC)"),
            "WD" => (0x0004_0000, "Write DAC (WD)"),
            "WO" => (0x0008_0000, "Write Owner (WO)"),
            "CC" => (0x0000_0001, "Create/Add (CC)"),
            "DC" => (0x0000_0002, "Delete Child (DC)"),
            "LC" => (0x0000_0004, "List/ReadTxn (LC)"),
            "SW" => (0x0000_0008, "WriteTxn (SW)"),
            "RP" => (0x0000_0010, "Classify/ReadProp (RP)"),
            "WP" => (0x0000_0020, "Enum/WriteProp (WP)"),
            "DT" => (0x0000_0040, "Open/DelTree (DT)"),
            "LO" => (0x0000_0080, "Read (LO)"),
            "CR" => (0x0000_0100, "ReadStats (CR)"),
            _ => (0, ""),
        };
        if bit != 0 {
            mask |= bit;
            labels.push(label.to_string());
        } else {
            labels.push(tok);
        }
        i += 2;
    }

    if labels.is_empty() {
        labels.push(r.to_string());
    }
    (mask, labels)
}

fn describe_rights_mask(mask: u32) -> Vec<String> {
    let mut out = Vec::new();
    if mask & 0x1000_0000 != 0 {
        out.push("Full Control".into());
    }
    if mask & 0x8000_0000 != 0 {
        out.push("Read (Generic)".into());
    }
    if mask & 0x4000_0000 != 0 {
        out.push("Write (Generic)".into());
    }
    if mask & 0x2000_0000 != 0 {
        out.push("Execute".into());
    }
    if mask & 0x0001_0000 != 0 {
        out.push("DELETE".into());
    }
    if mask & 0x0004_0000 != 0 {
        out.push("WRITE_DAC".into());
    }
    if mask & 0x0008_0000 != 0 {
        out.push("WRITE_OWNER".into());
    }
    if mask & 0x0002_0000 != 0 && out.is_empty() {
        out.push("READ_CONTROL".into());
    }
    // Common WFP object-specific bits (FWPM_ACTRL_*)
    if mask & 0x0000_0400 != 0 {
        out.push("WFP_WRITE".into());
    }
    if mask & 0x0000_0001 != 0 {
        out.push("WFP_ADD".into());
    }
    if mask & 0x0000_0002 != 0 {
        out.push("WFP_ADD_LINK".into());
    }
    if mask & 0x0000_0080 != 0 {
        out.push("WFP_READ".into());
    }
    if mask & 0x0000_0020 != 0 {
        out.push("WFP_ENUM".into());
    }
    if mask & 0x0000_0040 != 0 {
        out.push("WFP_OPEN".into());
    }
    if out.is_empty() {
        out.push(format!("0x{:08X}", mask));
    } else {
        out.push(format!("(0x{:08X})", mask));
    }
    out
}

fn evaluate_acl_protection(dacl_present: bool, aces: &[AceEntry]) -> (Option<bool>, String) {
    // NULL DACL = no DACL section -> unrestricted access in Windows.
    if !dacl_present {
        return (Some(true), "Không có DACL (Mặc định mở)".into());
    }
    // Empty DACL ("D:") = denies everyone.
    if aces.is_empty() {
        return (Some(false), "DACL rỗng (Chặn mọi tài khoản)".into());
    }

    const MODIFY_BITS: u32 =
        0x1000_0000 | 0x4000_0000 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x0000_0400;

    let is_broad_or_admin = |sid: &str| {
        matches!(
            sid,
            "BA" | "WD" | "BU" | "AU" | "S-1-5-32-544" | "S-1-5-32-545" | "S-1-5-11" | "S-1-1-0"
        )
    };

    let denied_admin = aces
        .iter()
        .any(|a| a.ace_type == "DENY" && is_broad_or_admin(&a.trustee_sid) && (a.rights_mask & MODIFY_BITS) != 0);
    if denied_admin {
        return (
            Some(false),
            "Bảo vệ chặt (Có luật DENY xóa/sửa với Admin)".into(),
        );
    }

    let allowed_admin = aces
        .iter()
        .any(|a| a.ace_type == "ALLOW" && is_broad_or_admin(&a.trustee_sid) && (a.rights_mask & MODIFY_BITS) != 0);
    if allowed_admin {
        (
            Some(true),
            "Admin có quyền xóa/sửa (có thể bị thay đổi)".into(),
        )
    } else {
        (
            Some(false),
            "Bảo vệ chặt (Chỉ SYSTEM / dịch vụ riêng được sửa)".into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_system_locked_sddl_as_protected() {
        let sddl = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x000200e0;;;BA)";
        let info = parse_sddl("Filter", "{1111}", sddl);

        assert!(info.dacl_present);
        assert!(info.dacl_protected);
        assert_eq!(info.owner.as_deref(), Some("NT AUTHORITY\\SYSTEM (SY)"));
        assert_eq!(info.group.as_deref(), Some("NT AUTHORITY\\SYSTEM (SY)"));
        assert_eq!(info.aces.len(), 2);
        assert_eq!(info.aces[0].ace_type, "ALLOW");
        assert_eq!(info.aces[0].trustee_name, "NT AUTHORITY\\SYSTEM");
        assert_eq!(info.aces[1].trustee_name, "BUILTIN\\Administrators");
        assert_eq!(info.admin_can_modify, Some(false));
        assert!(info.summary_label.contains("Bảo vệ chặt"));
    }

    #[test]
    fn parses_admin_writable_sddl_and_explicit_deny() {
        let writable = "O:BAG:SYD:(A;;SDWDWORC;;;BA)(A;;GA;;;SY)";
        let info_w = parse_sddl("SubLayer", "{2222}", writable);
        assert_eq!(info_w.admin_can_modify, Some(true));
        assert!(info_w.summary_label.contains("Admin có quyền xóa/sửa"));

        let denied = "O:SYG:SYD:(D;;SD;;;BA)(A;;GA;;;BA)";
        let info_d = parse_sddl("Filter", "{3333}", denied);
        assert_eq!(info_d.admin_can_modify, Some(false));
        assert!(info_d.summary_label.contains("DENY"));
    }

    #[test]
    fn distinguishes_null_dacl_from_empty_dacl() {
        let no_dacl = parse_sddl("Filter", "{4444}", "O:SYG:SY");
        assert!(!no_dacl.dacl_present);
        assert_eq!(no_dacl.admin_can_modify, Some(true));

        let empty_dacl = parse_sddl("Filter", "{5555}", "O:SYG:SYD:");
        assert!(empty_dacl.dacl_present);
        assert!(empty_dacl.aces.is_empty());
        assert_eq!(empty_dacl.admin_can_modify, Some(false));
    }
}
