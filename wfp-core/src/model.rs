use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::WfpError;
use crate::resolve::{csv_escape, json_escape, parse_ipv4_cidr, parse_ipv6_cidr, GuidKey};

/// Dedicated Provider & SubLayer GUIDs owned by `wfp-manager` so managed rules are
/// cleanly isolated from system / Windows Firewall / Antivirus rules.
/// Separate pairs are used for Persistent vs Dynamic sessions so they never collide.
pub const MANAGER_PROVIDER_KEY_STR: &str = "{6b4f8c21-9e14-4d73-8a5c-21f40e7c9b01}";
pub const MANAGER_SUBLAYER_KEY_STR: &str = "{7c5e9d32-0f25-4e84-9b6d-32a51f8d0c12}";
pub const MANAGER_DYNAMIC_PROVIDER_KEY_STR: &str = "{6b4f8c21-9e14-4d73-8a5c-21f40e7c9b02}";
pub const MANAGER_DYNAMIC_SUBLAYER_KEY_STR: &str = "{7c5e9d32-0f25-4e84-9b6d-32a51f8d0c13}";

pub const MANAGER_PROVIDER_NAME: &str = "WFP Manager (Persistent)";
pub const MANAGER_SUBLAYER_NAME: &str = "WFP Manager Custom Rules Sublayer (Persistent)";
pub const MANAGER_DYNAMIC_PROVIDER_NAME: &str = "WFP Manager (Dynamic Session)";
pub const MANAGER_DYNAMIC_SUBLAYER_NAME: &str = "WFP Manager Custom Rules Sublayer (Dynamic)";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WfpCondition {
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub match_type: String,
    #[serde(default)]
    pub value: String,
    /// Optional raw/original representation (e.g. NT device path before `C:\...` mapping).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WfpRule {
    #[serde(default)]
    pub filter_id: u64,
    #[serde(default)]
    pub filter_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub callout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callout_key: Option<String>,
    #[serde(default)]
    pub layer: String,
    #[serde(default)]
    pub layer_key: String,
    #[serde(default)]
    pub sublayer: String,
    #[serde(default)]
    pub sublayer_key: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub provider_key: Option<String>,
    #[serde(default)]
    pub weight: String,
    #[serde(default)]
    pub effective_weight: String,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<WfpCondition>,
}

impl WfpRule {
    /// Returns true if this rule belongs to our dedicated `wfp-manager` SubLayer/Provider
    /// (either Persistent or Dynamic).
    pub fn is_managed(&self) -> bool {
        let sub_match = self.sublayer_key.eq_ignore_ascii_case(MANAGER_SUBLAYER_KEY_STR)
            || self
                .sublayer_key
                .eq_ignore_ascii_case(MANAGER_DYNAMIC_SUBLAYER_KEY_STR);
        let prov_match = self
            .provider_key
            .as_deref()
            .map(|k| {
                k.eq_ignore_ascii_case(MANAGER_PROVIDER_KEY_STR)
                    || k.eq_ignore_ascii_case(MANAGER_DYNAMIC_PROVIDER_KEY_STR)
            })
            .unwrap_or(false);
        sub_match || prov_match
    }

    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            "<không tên>"
        } else {
            &self.name
        }
    }

    pub fn app_path(&self) -> Option<&str> {
        self.conditions
            .iter()
            .find(|c| c.field == "ALE_APP_ID")
            .map(|c| c.value.as_str())
    }
}

/// Metadata for a registered WFP Callout driver hook (`FwpmCalloutEnum0`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CalloutInfo {
    #[serde(default)]
    pub callout_id: u32,
    #[serde(default)]
    pub callout_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub applicable_layer: String,
    #[serde(default)]
    pub applicable_layer_key: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub provider_key: Option<String>,
    #[serde(default)]
    pub flags: Vec<String>,
}

impl CalloutInfo {
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            "<không tên>"
        } else {
            &self.name
        }
    }

    pub fn matches_search(&self, search: &str) -> bool {
        let q = search.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_lowercase().contains(&q)
            || self.description.to_lowercase().contains(&q)
            || self.callout_key.to_lowercase().contains(&q)
            || self.callout_id.to_string().contains(&q)
            || self.applicable_layer.to_lowercase().contains(&q)
            || self.applicable_layer_key.to_lowercase().contains(&q)
            || self
                .provider
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(&q)
            || self.flags.iter().any(|f| f.to_lowercase().contains(&q))
    }
}

/// Metadata for a built-in Windows Filtering Platform Layer (`FwpmLayerEnum0`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LayerInfo {
    #[serde(default)]
    pub layer_id: u32,
    #[serde(default)]
    pub layer_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub field_count: usize,
}

impl LayerInfo {
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            "<không tên>"
        } else {
            &self.name
        }
    }

    pub fn matches_search(&self, search: &str) -> bool {
        let q = search.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_lowercase().contains(&q)
            || self.description.to_lowercase().contains(&q)
            || self.layer_key.to_lowercase().contains(&q)
            || self.layer_id.to_string().contains(&q)
            || self.flags.iter().any(|f| f.to_lowercase().contains(&q))
    }
}

/// Metadata for a WFP SubLayer (`FwpmSubLayerEnum0`), including arbitration `weight` (0..=65535).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubLayerInfo {
    #[serde(default)]
    pub sublayer_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub provider_key: Option<String>,
    #[serde(default)]
    pub weight: u16,
    #[serde(default)]
    pub flags: Vec<String>,
}

impl SubLayerInfo {
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            "<không tên>"
        } else {
            &self.name
        }
    }

    pub fn matches_search(&self, search: &str) -> bool {
        let q = search.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_lowercase().contains(&q)
            || self.description.to_lowercase().contains(&q)
            || self.sublayer_key.to_lowercase().contains(&q)
            || self.weight.to_string().contains(&q)
            || self
                .provider
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(&q)
            || self.flags.iter().any(|f| f.to_lowercase().contains(&q))
    }
}

// ============================================================================
// Stage 2: Safe Rule Creation Specification & Validation
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleAction {
    #[default]
    Block,
    Permit,
}

impl RuleAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Block => "BLOCK (Chặn)",
            Self::Permit => "PERMIT (Cho phép)",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Permit => "PERMIT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleDirection {
    #[default]
    Outbound,
    Inbound,
}

impl RuleDirection {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Outbound => "Outbound (Đi ra)",
            Self::Inbound => "Inbound (Đi vào)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersion {
    #[default]
    Ipv4,
    Ipv6,
}

impl IpVersion {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }
}

/// WFP layer family for rules created strictly inside `wfp-manager`'s own isolated SubLayer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LayerKind {
    #[default]
    AleAuth,
    Transport,
    AleConnectRedirect,
    AleBindRedirect,
}

impl LayerKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AleAuth => "ALE Auth (Connect / Recv)",
            Self::Transport => "Transport (Inbound / Outbound L4)",
            Self::AleConnectRedirect => "ALE Connect Redirect",
            Self::AleBindRedirect => "ALE Bind Redirect",
        }
    }

    pub fn supports_app_id(&self) -> bool {
        !matches!(self, Self::Transport)
    }

    pub fn supports_remote_addr_port(&self) -> bool {
        !matches!(self, Self::AleBindRedirect)
    }

    pub fn uses_direction(&self) -> bool {
        matches!(self, Self::AleAuth | Self::Transport)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtocolFilter {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
}

impl ProtocolFilter {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Any => "Mọi giao thức",
            Self::Tcp => "TCP (6)",
            Self::Udp => "UDP (17)",
            Self::Icmp => "ICMP (1)",
            Self::IcmpV6 => "ICMPv6 (58)",
        }
    }

    pub fn protocol_number(&self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Icmp => Some(1),
            Self::IcmpV6 => Some(58),
        }
    }

    pub fn supports_ports(&self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortFilter {
    #[default]
    Any,
    Single(u16),
    Range { start: u16, end: u16 },
}

impl PortFilter {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(Self::Any);
        }
        if let Some((a, b)) = trimmed.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("Port bắt đầu không hợp lệ: '{}'", a.trim()))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("Port kết thúc không hợp lệ: '{}'", b.trim()))?;
            if start == 0 || end == 0 {
                return Err("Port phải nằm trong khoảng 1..=65535".to_string());
            }
            if start > end {
                return Err(format!(
                    "Khoảng port không hợp lệ: {} lớn hơn {}",
                    start, end
                ));
            }
            if start == end {
                Ok(Self::Single(start))
            } else {
                Ok(Self::Range { start, end })
            }
        } else {
            let port: u16 = trimmed
                .parse()
                .map_err(|_| format!("Số port không hợp lệ: '{}'", trimmed))?;
            if port == 0 {
                return Err("Port phải nằm trong khoảng 1..=65535".to_string());
            }
            Ok(Self::Single(port))
        }
    }

    pub fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCidr {
    V4 { addr: u32, mask: u32 },
    V6 { addr: [u8; 16], prefix_len: u8 },
}

/// User-facing specification for creating a new custom WFP rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRuleSpec {
    pub name: String,
    pub description: String,
    pub action: RuleAction,
    pub layer_kind: LayerKind,
    pub direction: RuleDirection,
    pub ip_version: IpVersion,
    pub protocol: ProtocolFilter,
    pub app_path: Option<String>,
    pub remote_cidr: Option<String>,
    pub remote_port: PortFilter,
    pub local_port: PortFilter,
    pub weight: u8,
    pub persistent: bool,
    /// Optional target SubLayer GUID (`{...}` or bare). When `None`, the rule is
    /// placed into WFP Manager's own default SubLayer for the active session mode.
    pub sublayer_key: Option<String>,
}

impl Default for NewRuleSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: String::new(),
            action: RuleAction::Block,
            layer_kind: LayerKind::AleAuth,
            direction: RuleDirection::Outbound,
            ip_version: IpVersion::Ipv4,
            protocol: ProtocolFilter::Any,
            app_path: None,
            remote_cidr: None,
            remote_port: PortFilter::Any,
            local_port: PortFilter::Any,
            weight: 10,
            persistent: false,
            sublayer_key: None,
        }
    }
}

/// Validated, normalized specification ready for `WfpBackend::add_filter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRuleSpec {
    pub name: String,
    pub description: String,
    pub action: RuleAction,
    pub layer_kind: LayerKind,
    pub direction: RuleDirection,
    pub ip_version: IpVersion,
    pub protocol: ProtocolFilter,
    pub app_path: Option<String>,
    pub remote_cidr: Option<ParsedCidr>,
    pub remote_port: PortFilter,
    pub local_port: PortFilter,
    pub weight: u8,
    pub persistent: bool,
    pub sublayer_key: Option<GuidKey>,
}

impl ValidatedRuleSpec {
    pub fn layer_display_name(&self) -> &'static str {
        match (self.layer_kind, self.direction, self.ip_version) {
            (LayerKind::AleAuth, RuleDirection::Outbound, IpVersion::Ipv4) => {
                "ALE Connect v4 Layer"
            }
            (LayerKind::AleAuth, RuleDirection::Outbound, IpVersion::Ipv6) => {
                "ALE Connect v6 Layer"
            }
            (LayerKind::AleAuth, RuleDirection::Inbound, IpVersion::Ipv4) => {
                "ALE Receive/Accept v4 Layer"
            }
            (LayerKind::AleAuth, RuleDirection::Inbound, IpVersion::Ipv6) => {
                "ALE Receive/Accept v6 Layer"
            }
            (LayerKind::Transport, RuleDirection::Outbound, IpVersion::Ipv4) => {
                "Outbound Transport v4 Layer"
            }
            (LayerKind::Transport, RuleDirection::Outbound, IpVersion::Ipv6) => {
                "Outbound Transport v6 Layer"
            }
            (LayerKind::Transport, RuleDirection::Inbound, IpVersion::Ipv4) => {
                "Inbound Transport v4 Layer"
            }
            (LayerKind::Transport, RuleDirection::Inbound, IpVersion::Ipv6) => {
                "Inbound Transport v6 Layer"
            }
            (LayerKind::AleConnectRedirect, _, IpVersion::Ipv4) => {
                "ALE Connect Redirect v4 Layer"
            }
            (LayerKind::AleConnectRedirect, _, IpVersion::Ipv6) => {
                "ALE Connect Redirect v6 Layer"
            }
            (LayerKind::AleBindRedirect, _, IpVersion::Ipv4) => "ALE Bind Redirect v4 Layer",
            (LayerKind::AleBindRedirect, _, IpVersion::Ipv6) => "ALE Bind Redirect v6 Layer",
        }
    }
}

impl NewRuleSpec {
    pub fn validate(&self, engine_is_dynamic: bool) -> Result<ValidatedRuleSpec, WfpError> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err(WfpError::Validation("Tên rule không được để trống.".into()));
        }
        if name.len() > 128 {
            return Err(WfpError::Validation(
                "Tên rule không được vượt quá 128 ký tự.".into(),
            ));
        }

        if self.weight > 15 {
            return Err(WfpError::Validation(format!(
                "Weight phải nằm trong khoảng 0..=15 (nhận: {}).",
                self.weight
            )));
        }

        if self.persistent && engine_is_dynamic {
            return Err(WfpError::Validation(
                "Không thể tạo rule Persistent trong Dynamic Session. Hãy tắt chế độ Persistent hoặc mở lại bằng Standard Session."
                    .into(),
            ));
        }

        if self.protocol == ProtocolFilter::Icmp && self.ip_version != IpVersion::Ipv4 {
            return Err(WfpError::Validation(
                "Giao thức ICMP (1) chỉ dùng với IPv4; hãy chọn ICMPv6 cho IPv6.".into(),
            ));
        }
        if self.protocol == ProtocolFilter::IcmpV6 && self.ip_version != IpVersion::Ipv6 {
            return Err(WfpError::Validation(
                "Giao thức ICMPv6 (58) chỉ dùng với IPv6; hãy chọn ICMP cho IPv4.".into(),
            ));
        }

        if (!self.remote_port.is_any() || !self.local_port.is_any())
            && !self.protocol.supports_ports()
        {
            return Err(WfpError::Validation(
                "Khi lọc theo Port, bạn phải chọn giao thức TCP hoặc UDP.".into(),
            ));
        }

        let app_path = self
            .app_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if app_path.is_some() && !self.layer_kind.supports_app_id() {
            return Err(WfpError::Validation(
                "Layer Transport (Inbound/Outbound) không hỗ trợ điều kiện ALE_APP_ID (.exe). Hãy bỏ đường dẫn .exe hoặc chuyển sang tầng ALE.".into(),
            ));
        }

        let remote_cidr_raw = self
            .remote_cidr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if !self.layer_kind.supports_remote_addr_port()
            && (remote_cidr_raw.is_some() || !self.remote_port.is_any())
        {
            return Err(WfpError::Validation(
                "Layer ALE Bind Redirect không hỗ trợ điều kiện Remote IP/CIDR hoặc Remote Port. Chỉ dùng App (.exe), Protocol hoặc Local Port.".into(),
            ));
        }

        let remote_cidr = match remote_cidr_raw {
            Some(cidr_str) => Some(match self.ip_version {
                IpVersion::Ipv4 => {
                    let (addr, mask) =
                        parse_ipv4_cidr(cidr_str).map_err(WfpError::Validation)?;
                    ParsedCidr::V4 { addr, mask }
                }
                IpVersion::Ipv6 => {
                    let (addr, prefix_len) =
                        parse_ipv6_cidr(cidr_str).map_err(WfpError::Validation)?;
                    ParsedCidr::V6 { addr, prefix_len }
                }
            }),
            None => None,
        };

        let has_any_condition = app_path.is_some()
            || remote_cidr.is_some()
            || !self.remote_port.is_any()
            || !self.local_port.is_any()
            || self.protocol != ProtocolFilter::Any;

        // Safety guard: refuse blanket BLOCK rules with zero conditions to prevent accidental full network lockout.
        if self.action == RuleAction::Block && !has_any_condition {
            return Err(WfpError::Validation(
                "Để tránh chặn nhầm toàn bộ mạng máy tính, rule BLOCK bắt buộc phải có ít nhất 1 điều kiện (App .exe, IP/CIDR, Port hoặc Giao thức)."
                    .into(),
            ));
        }

        let sublayer_key = match self
            .sublayer_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(GuidKey::parse(raw).map_err(WfpError::Validation)?),
            None => None,
        };

        Ok(ValidatedRuleSpec {
            name,
            description: self.description.trim().to_string(),
            action: self.action,
            layer_kind: self.layer_kind,
            direction: self.direction,
            ip_version: self.ip_version,
            protocol: self.protocol,
            app_path,
            remote_cidr,
            remote_port: self.remote_port,
            local_port: self.local_port,
            weight: self.weight,
            persistent: self.persistent,
            sublayer_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedRule {
    pub filter_id: u64,
    pub filter_key: String,
}

// ============================================================================
// Stage 1: Filtering, Sorting, Summary, Export
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActionFilter {
    #[default]
    All,
    Permit,
    Block,
    Callout,
    Other,
}

impl ActionFilter {
    pub fn label(&self) -> &'static str {
        match self {
            Self::All => "Tất cả Action",
            Self::Permit => "PERMIT",
            Self::Block => "BLOCK",
            Self::Callout => "CALLOUT_*",
            Self::Other => "Khác",
        }
    }

    pub fn matches(&self, action: &str) -> bool {
        match self {
            Self::All => true,
            Self::Permit => action == "PERMIT",
            Self::Block => action == "BLOCK",
            Self::Callout => action.starts_with("CALLOUT"),
            Self::Other => {
                action != "PERMIT" && action != "BLOCK" && !action.starts_with("CALLOUT")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    FilterId,
    Action,
    Name,
    Layer,
    Provider,
    ConditionCount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

impl SortOrder {
    pub fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterQuery {
    pub search: String,
    pub action: ActionFilter,
    pub layer: Option<String>,
    pub sublayer: Option<String>,
    pub provider: Option<String>,
    pub managed_only: bool,
    pub sort_by: SortColumn,
    pub sort_order: SortOrder,
}

impl FilterQuery {
    pub fn matches(&self, rule: &WfpRule) -> bool {
        if self.managed_only && !rule.is_managed() {
            return false;
        }
        if !self.action.matches(&rule.action) {
            return false;
        }
        if let Some(ref layer) = self.layer {
            if !layer.is_empty() && rule.layer != *layer {
                return false;
            }
        }
        if let Some(ref sublayer) = self.sublayer {
            if !sublayer.is_empty() && rule.sublayer != *sublayer {
                return false;
            }
        }
        if let Some(ref provider) = self.provider {
            if !provider.is_empty() && rule.provider.as_deref().unwrap_or("") != provider {
                return false;
            }
        }
        let q = self.search.trim().to_lowercase();
        if !q.is_empty() {
            let hit = rule.name.to_lowercase().contains(&q)
                || rule.description.to_lowercase().contains(&q)
                || rule.layer.to_lowercase().contains(&q)
                || rule.sublayer.to_lowercase().contains(&q)
                || rule.filter_key.to_lowercase().contains(&q)
                || rule.filter_id.to_string().contains(&q)
                || rule
                    .provider
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || rule
                    .callout
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || rule
                    .callout_key
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || rule.conditions.iter().any(|c| {
                    c.field.to_lowercase().contains(&q)
                        || c.value.to_lowercase().contains(&q)
                        || c.raw_value
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&q)
                });
            if !hit {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSummary {
    pub total: usize,
    pub permit: usize,
    pub block: usize,
    pub callout: usize,
    pub other: usize,
    pub managed: usize,
    pub by_action: BTreeMap<String, usize>,
    pub by_layer: Vec<(String, usize)>,
    pub by_provider: Vec<(String, usize)>,
}

impl RuleSummary {
    pub fn from_rules<'a>(rules: impl IntoIterator<Item = &'a WfpRule>) -> Self {
        let mut summary = Self::default();
        let mut layers: BTreeMap<String, usize> = BTreeMap::new();
        let mut providers: BTreeMap<String, usize> = BTreeMap::new();

        for rule in rules {
            summary.total += 1;
            if rule.is_managed() {
                summary.managed += 1;
            }
            if rule.action == "PERMIT" {
                summary.permit += 1;
            } else if rule.action == "BLOCK" {
                summary.block += 1;
            } else if rule.action.starts_with("CALLOUT") {
                summary.callout += 1;
            } else {
                summary.other += 1;
            }
            *summary.by_action.entry(rule.action.clone()).or_insert(0) += 1;
            *layers.entry(rule.layer.clone()).or_insert(0) += 1;
            let prov = rule
                .provider
                .clone()
                .unwrap_or_else(|| "<không có provider>".to_string());
            *providers.entry(prov).or_insert(0) += 1;
        }

        let mut layer_vec: Vec<(String, usize)> = layers.into_iter().collect();
        layer_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        summary.by_layer = layer_vec;

        let mut prov_vec: Vec<(String, usize)> = providers.into_iter().collect();
        prov_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        summary.by_provider = prov_vec;

        summary
    }
}

pub fn apply_query<'a>(rules: &'a [WfpRule], query: &FilterQuery) -> Vec<&'a WfpRule> {
    let mut out: Vec<&WfpRule> = rules.iter().filter(|r| query.matches(r)).collect();

    out.sort_by(|a, b| {
        let ord = match query.sort_by {
            SortColumn::FilterId => a.filter_id.cmp(&b.filter_id),
            SortColumn::Action => a
                .action
                .cmp(&b.action)
                .then_with(|| a.filter_id.cmp(&b.filter_id)),
            SortColumn::Name => a
                .display_name()
                .to_lowercase()
                .cmp(&b.display_name().to_lowercase())
                .then_with(|| a.filter_id.cmp(&b.filter_id)),
            SortColumn::Layer => a
                .layer
                .cmp(&b.layer)
                .then_with(|| a.filter_id.cmp(&b.filter_id)),
            SortColumn::Provider => a
                .provider
                .as_deref()
                .unwrap_or("")
                .cmp(b.provider.as_deref().unwrap_or(""))
                .then_with(|| a.filter_id.cmp(&b.filter_id)),
            SortColumn::ConditionCount => a
                .conditions
                .len()
                .cmp(&b.conditions.len())
                .then_with(|| a.filter_id.cmp(&b.filter_id)),
        };
        match query.sort_order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        }
    });

    out
}

pub fn export_rules_json(rules: &[&WfpRule]) -> String {
    let mut out = String::from("[\n");
    for (i, rule) in rules.iter().enumerate() {
        let comma = if i + 1 < rules.len() { "," } else { "" };
        let provider_json = rule
            .provider
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        let provider_key_json = rule
            .provider_key
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        let callout_json = rule
            .callout
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        let callout_key_json = rule
            .callout_key
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        let flags_json: Vec<String> = rule.flags.iter().map(|f| json_escape(f)).collect();
        let conds_json: Vec<String> = rule
            .conditions
            .iter()
            .map(|c| {
                let raw_part = match &c.raw_value {
                    Some(raw) => format!(",\"raw_value\":{}", json_escape(raw)),
                    None => String::new(),
                };
                format!(
                    "{{\"field\":{},\"match_type\":{},\"value\":{}{}}}",
                    json_escape(&c.field),
                    json_escape(&c.match_type),
                    json_escape(&c.value),
                    raw_part
                )
            })
            .collect();

        out.push_str(&format!(
            "  {{\"filter_id\":{},\"filter_key\":{},\"name\":{},\"description\":{},\"action\":{},\"callout\":{},\"callout_key\":{},\"layer\":{},\"layer_key\":{},\"sublayer\":{},\"sublayer_key\":{},\"provider\":{},\"provider_key\":{},\"managed\":{},\"weight\":{},\"effective_weight\":{},\"flags\":[{}],\"conditions\":[{}]}}{}\n",
            rule.filter_id,
            json_escape(&rule.filter_key),
            json_escape(&rule.name),
            json_escape(&rule.description),
            json_escape(&rule.action),
            callout_json,
            callout_key_json,
            json_escape(&rule.layer),
            json_escape(&rule.layer_key),
            json_escape(&rule.sublayer),
            json_escape(&rule.sublayer_key),
            provider_json,
            provider_key_json,
            rule.is_managed(),
            json_escape(&rule.weight),
            json_escape(&rule.effective_weight),
            flags_json.join(","),
            conds_json.join(","),
            comma
        ));
    }
    out.push(']');
    out
}

pub fn export_rules_csv(rules: &[&WfpRule]) -> String {
    let mut out = String::from(
        "filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions,callout,callout_key\n",
    );
    for rule in rules {
        let conds = rule
            .conditions
            .iter()
            .map(|c| format!("{} {} {}", c.field, c.match_type, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        let flags = rule.flags.join("|");
        let row = [
            rule.filter_id.to_string(),
            csv_escape(&rule.filter_key),
            csv_escape(&rule.action),
            csv_escape(&rule.name),
            csv_escape(&rule.description),
            csv_escape(&rule.layer),
            csv_escape(&rule.sublayer),
            csv_escape(rule.provider.as_deref().unwrap_or("")),
            rule.is_managed().to_string(),
            csv_escape(&rule.weight),
            csv_escape(&flags),
            csv_escape(&conds),
            csv_escape(rule.callout.as_deref().unwrap_or("")),
            csv_escape(rule.callout_key.as_deref().unwrap_or("")),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule(id: u64, action: &str, name: &str, layer: &str, managed: bool) -> WfpRule {
        WfpRule {
            filter_id: id,
            filter_key: format!("{{00000000-0000-0000-0000-{:012}}}", id),
            name: name.to_string(),
            description: format!("Desc for {}", name),
            action: action.to_string(),
            callout: None,
            callout_key: None,
            layer: layer.to_string(),
            layer_key: "{11111111-1111-1111-1111-111111111111}".to_string(),
            sublayer: if managed {
                MANAGER_SUBLAYER_NAME.to_string()
            } else {
                "MPSSVC".to_string()
            },
            sublayer_key: if managed {
                MANAGER_SUBLAYER_KEY_STR.to_string()
            } else {
                "{22222222-2222-2222-2222-222222222222}".to_string()
            },
            provider: Some(if managed {
                MANAGER_PROVIDER_NAME.to_string()
            } else {
                "Microsoft Corporation".to_string()
            }),
            provider_key: Some(if managed {
                MANAGER_PROVIDER_KEY_STR.to_string()
            } else {
                "{33333333-3333-3333-3333-333333333333}".to_string()
            }),
            weight: "10".to_string(),
            effective_weight: "10".to_string(),
            flags: vec!["INDEXED".to_string()],
            conditions: vec![WfpCondition {
                field: "ALE_APP_ID".to_string(),
                match_type: "==".to_string(),
                value: format!(
                    r"C:\Windows\System32\{}.exe",
                    name.to_lowercase().replace(' ', "_")
                ),
                raw_value: Some(format!(
                    r"\device\harddiskvolume3\windows\system32\{}.exe",
                    name.to_lowercase().replace(' ', "_")
                )),
            }],
        }
    }

    #[test]
    fn port_filter_parses_single_range_and_rejects_invalid() {
        assert_eq!(PortFilter::parse("").unwrap(), PortFilter::Any);
        assert_eq!(PortFilter::parse("443").unwrap(), PortFilter::Single(443));
        assert_eq!(
            PortFilter::parse("8000-8080").unwrap(),
            PortFilter::Range {
                start: 8000,
                end: 8080
            }
        );
        assert_eq!(
            PortFilter::parse("80 - 80").unwrap(),
            PortFilter::Single(80)
        );
        assert!(PortFilter::parse("0").is_err());
        assert!(PortFilter::parse("8080-8000").is_err());
        assert!(PortFilter::parse("abc").is_err());
        assert!(PortFilter::parse("70000").is_err());
    }

    #[test]
    fn new_rule_spec_validation_enforces_all_safety_invariants() {
        // Empty name rejected
        assert!(NewRuleSpec::default().validate(true).is_err());

        // Blanket BLOCK without conditions rejected
        let blanket_block = NewRuleSpec {
            name: "Block Everything".into(),
            action: RuleAction::Block,
            ..Default::default()
        };
        assert!(blanket_block.validate(true).is_err());

        // Persistent inside dynamic session rejected
        let pers_in_dyn = NewRuleSpec {
            name: "Block 1.1.1.1".into(),
            remote_cidr: Some("1.1.1.1".into()),
            persistent: true,
            ..Default::default()
        };
        assert!(pers_in_dyn.validate(true).is_err());
        assert!(pers_in_dyn.validate(false).is_ok());

        // Port without TCP/UDP rejected
        let port_no_proto = NewRuleSpec {
            name: "Block 443".into(),
            remote_port: PortFilter::Single(443),
            protocol: ProtocolFilter::Any,
            ..Default::default()
        };
        assert!(port_no_proto.validate(true).is_err());

        // Port WITH TCP succeeds
        let port_tcp = NewRuleSpec {
            protocol: ProtocolFilter::Tcp,
            ..port_no_proto
        };
        let valid = port_tcp.validate(true).unwrap();
        assert_eq!(valid.layer_display_name(), "ALE Connect v4 Layer");

        // ICMP vs IPv6 mismatch rejected
        let icmp_v6_mismatch = NewRuleSpec {
            name: "Bad ICMP".into(),
            ip_version: IpVersion::Ipv6,
            protocol: ProtocolFilter::Icmp,
            ..Default::default()
        };
        assert!(icmp_v6_mismatch.validate(true).is_err());

        // Weight > 15 rejected
        let heavy = NewRuleSpec {
            name: "Too Heavy".into(),
            remote_cidr: Some("192.0.2.1".into()),
            weight: 16,
            ..Default::default()
        };
        assert!(heavy.validate(true).is_err());

        // Invalid IPv4 CIDR rejected
        let bad_cidr = NewRuleSpec {
            name: "Bad IP".into(),
            remote_cidr: Some("2001:db8::1".into()),
            ip_version: IpVersion::Ipv4,
            ..Default::default()
        };
        assert!(bad_cidr.validate(true).is_err());

        // Valid IPv6 rule passes
        let good_v6 = NewRuleSpec {
            name: "Block v6".into(),
            ip_version: IpVersion::Ipv6,
            direction: RuleDirection::Inbound,
            remote_cidr: Some("2001:db8::/32".into()),
            ..Default::default()
        };
        let v6 = good_v6.validate(true).unwrap();
        assert_eq!(v6.layer_display_name(), "ALE Receive/Accept v6 Layer");

        // Transport layer rejects ALE_APP_ID but allows IP/Port/Protocol
        let trans_app = NewRuleSpec {
            name: "Bad Transport App".into(),
            layer_kind: LayerKind::Transport,
            app_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            remote_cidr: Some("192.0.2.1".into()),
            ..Default::default()
        };
        assert!(trans_app.validate(true).is_err());

        let trans_ok = NewRuleSpec {
            name: "Good Transport Block".into(),
            layer_kind: LayerKind::Transport,
            direction: RuleDirection::Outbound,
            protocol: ProtocolFilter::Tcp,
            remote_cidr: Some("192.0.2.1/32".into()),
            remote_port: PortFilter::Single(443),
            ..Default::default()
        };
        assert_eq!(
            trans_ok.validate(true).unwrap().layer_display_name(),
            "Outbound Transport v4 Layer"
        );

        // Bind Redirect rejects Remote IP/Port but allows App / Local Port
        let bind_remote = NewRuleSpec {
            name: "Bad Bind Remote".into(),
            layer_kind: LayerKind::AleBindRedirect,
            remote_cidr: Some("192.0.2.1".into()),
            ..Default::default()
        };
        assert!(bind_remote.validate(true).is_err());

        let bind_ok = NewRuleSpec {
            name: "Good Bind Local".into(),
            layer_kind: LayerKind::AleBindRedirect,
            protocol: ProtocolFilter::Udp,
            local_port: PortFilter::Single(5353),
            ..Default::default()
        };
        assert_eq!(
            bind_ok.validate(true).unwrap().layer_display_name(),
            "ALE Bind Redirect v4 Layer"
        );

        // Custom SubLayer GUID validation: blank -> None, valid GUID -> Some, invalid -> Err
        let blank_sub = NewRuleSpec {
            name: "Blank Sublayer".into(),
            remote_cidr: Some("192.0.2.1".into()),
            sublayer_key: Some("   ".into()),
            ..Default::default()
        };
        assert!(blank_sub.validate(true).unwrap().sublayer_key.is_none());

        let valid_sub = NewRuleSpec {
            name: "Custom Sublayer".into(),
            remote_cidr: Some("192.0.2.1".into()),
            sublayer_key: Some("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}".into()),
            ..Default::default()
        };
        assert_eq!(
            valid_sub.validate(true).unwrap().sublayer_key.unwrap().to_string(),
            "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
        );

        let bad_sub = NewRuleSpec {
            name: "Bad Sublayer".into(),
            remote_cidr: Some("192.0.2.1".into()),
            sublayer_key: Some("not-a-guid".into()),
            ..Default::default()
        };
        assert!(bad_sub.validate(true).is_err());
    }

    #[test]
    fn filter_query_matches_search_action_layer_and_managed() {
        let rules = vec![
            sample_rule(1, "PERMIT", "Allow Curl", "ALE Connect v4 Layer", false),
            sample_rule(2, "BLOCK", "Block Test", "ALE Connect v4 Layer", true),
            sample_rule(3, "CALLOUT_INSPECTION", "Defender", "ALE Receive v4", false),
        ];

        let q = FilterQuery {
            search: "allow_curl.exe".into(),
            ..Default::default()
        };
        let res = apply_query(&rules, &q);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].filter_id, 1);

        let q_managed = FilterQuery {
            managed_only: true,
            ..Default::default()
        };
        let res_m = apply_query(&rules, &q_managed);
        assert_eq!(res_m.len(), 1);
        assert_eq!(res_m[0].filter_id, 2);

        let q_callout = FilterQuery {
            action: ActionFilter::Callout,
            ..Default::default()
        };
        let res_c = apply_query(&rules, &q_callout);
        assert_eq!(res_c.len(), 1);
        assert_eq!(res_c[0].filter_id, 3);
    }

    #[test]
    fn sorting_ascending_and_descending() {
        let rules = vec![
            sample_rule(10, "PERMIT", "Zeta", "Layer B", false),
            sample_rule(2, "BLOCK", "Alpha", "Layer A", false),
        ];

        let q_asc = FilterQuery {
            sort_by: SortColumn::Name,
            sort_order: SortOrder::Asc,
            ..Default::default()
        };
        assert_eq!(apply_query(&rules, &q_asc)[0].name, "Alpha");

        let q_desc = FilterQuery {
            sort_by: SortColumn::Name,
            sort_order: SortOrder::Desc,
            ..Default::default()
        };
        assert_eq!(apply_query(&rules, &q_desc)[0].name, "Zeta");
    }

    #[test]
    fn summary_aggregates_counts_correctly() {
        let rules = vec![
            sample_rule(1, "PERMIT", "A", "Layer 1", false),
            sample_rule(2, "BLOCK", "B", "Layer 1", true),
            sample_rule(3, "CALLOUT_TERMINATING", "C", "Layer 2", false),
            sample_rule(4, "CONTINUE", "D", "Layer 2", false),
        ];
        let refs: Vec<&WfpRule> = rules.iter().collect();
        let s = RuleSummary::from_rules(refs);
        assert_eq!(s.total, 4);
        assert_eq!(s.permit, 1);
        assert_eq!(s.block, 1);
        assert_eq!(s.callout, 1);
        assert_eq!(s.other, 1);
        assert_eq!(s.managed, 1);
        assert_eq!(s.by_layer.len(), 2);
    }

    #[test]
    fn json_and_csv_exports_contain_expected_fields() {
        let r = sample_rule(42, "BLOCK", "Rule, \"Quoted\"", "ALE Connect v4", true);
        let refs = vec![&r];

        let json = export_rules_json(&refs);
        assert!(json.starts_with('[') && json.ends_with(']'));
        assert!(json.contains("\"filter_id\":42"));
        assert!(json.contains("\"managed\":true"));
        assert!(json.contains("Rule, \\\"Quoted\\\""));

        let csv = export_rules_csv(&refs);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("filter_id,filter_key,action"));
        assert!(lines[1].contains("\"Rule, \"\"Quoted\"\"\""));
    }
}
