use std::sync::Mutex;

use crate::error::WfpError;
use crate::model::{
    CalloutInfo, CreatedRule, LayerInfo, ParsedCidr, PortFilter, SubLayerInfo, ValidatedRuleSpec,
    WfpCondition, WfpRule, MANAGER_DYNAMIC_PROVIDER_KEY_STR, MANAGER_DYNAMIC_PROVIDER_NAME,
    MANAGER_DYNAMIC_SUBLAYER_KEY_STR, MANAGER_DYNAMIC_SUBLAYER_NAME, MANAGER_PROVIDER_KEY_STR,
    MANAGER_PROVIDER_NAME, MANAGER_SUBLAYER_KEY_STR, MANAGER_SUBLAYER_NAME,
};
use crate::resolve::{format_ip_protocol, format_ipv4_mask, format_ipv6_mask, GuidKey};
use crate::security::SecurityDescriptorInfo;
use crate::win32::{generate_guid, Win32Engine};

/// Abstraction over WFP Engine operations so `WfpManager` and `wfp-gui` can be
/// unit- and integration-tested without touching the host's live firewall.
pub trait WfpBackend: Send {
    fn is_dynamic(&self) -> bool;
    fn list_filters(&self) -> Result<Vec<WfpRule>, WfpError>;
    fn list_callouts(&self) -> Result<Vec<CalloutInfo>, WfpError>;
    fn list_layers(&self) -> Result<Vec<LayerInfo>, WfpError>;
    fn list_sublayers(&self) -> Result<Vec<SubLayerInfo>, WfpError>;
    fn get_filter_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError>;
    fn get_sublayer_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError>;
    fn get_provider_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError>;
    fn add_filter(&mut self, spec: &ValidatedRuleSpec) -> Result<CreatedRule, WfpError>;
    fn delete_filter_by_key(&mut self, key: GuidKey) -> Result<(), WfpError>;
}

/// Real Windows Filtering Platform backend backed by `fwpuclnt.dll`.
pub struct Win32WfpBackend {
    engine: Win32Engine,
}

impl Win32WfpBackend {
    pub fn open(dynamic: bool) -> Result<Self, WfpError> {
        let engine = Win32Engine::open(dynamic)?;
        Ok(Self { engine })
    }
}

impl WfpBackend for Win32WfpBackend {
    fn is_dynamic(&self) -> bool {
        self.engine.is_dynamic()
    }

    fn list_filters(&self) -> Result<Vec<WfpRule>, WfpError> {
        self.engine.list_filters()
    }

    fn list_callouts(&self) -> Result<Vec<CalloutInfo>, WfpError> {
        self.engine.list_callouts()
    }

    fn list_layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        self.engine.list_layers()
    }

    fn list_sublayers(&self) -> Result<Vec<SubLayerInfo>, WfpError> {
        self.engine.list_sublayers()
    }

    fn get_filter_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        self.engine.get_filter_security(key)
    }

    fn get_sublayer_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        self.engine.get_sublayer_security(key)
    }

    fn get_provider_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        self.engine.get_provider_security(key)
    }

    fn add_filter(&mut self, spec: &ValidatedRuleSpec) -> Result<CreatedRule, WfpError> {
        self.engine.add_filter(spec)
    }

    fn delete_filter_by_key(&mut self, key: GuidKey) -> Result<(), WfpError> {
        self.engine.delete_filter_by_key(key)
    }
}

/// In-memory mock backend for deterministic unit and integration tests (Stage 1 & Stage 2).
#[derive(Debug)]
pub struct MockWfpBackend {
    pub dynamic: bool,
    pub rules: Mutex<Vec<WfpRule>>,
    pub callouts: Mutex<Vec<CalloutInfo>>,
    pub layers: Mutex<Vec<LayerInfo>>,
    pub sublayers: Mutex<Vec<SubLayerInfo>>,
    pub next_id: u64,
    pub list_error: Option<WfpError>,
    pub add_error: Option<WfpError>,
    pub delete_error: Option<WfpError>,
    pub delete_calls: Vec<GuidKey>,
}

impl Default for MockWfpBackend {
    fn default() -> Self {
        Self {
            dynamic: true,
            rules: Mutex::new(Vec::new()),
            callouts: Mutex::new(Vec::new()),
            layers: Mutex::new(Vec::new()),
            sublayers: Mutex::new(Vec::new()),
            next_id: 90_000,
            list_error: None,
            add_error: None,
            delete_error: None,
            delete_calls: Vec::new(),
        }
    }
}

impl MockWfpBackend {
    pub fn with_rules(rules: Vec<WfpRule>) -> Self {
        Self {
            rules: Mutex::new(rules),
            ..Default::default()
        }
    }

    pub fn with_rules_and_callouts(rules: Vec<WfpRule>, callouts: Vec<CalloutInfo>) -> Self {
        Self {
            rules: Mutex::new(rules),
            callouts: Mutex::new(callouts),
            ..Default::default()
        }
    }

    pub fn with_mode(rules: Vec<WfpRule>, dynamic: bool) -> Self {
        Self {
            dynamic,
            rules: Mutex::new(rules),
            ..Default::default()
        }
    }

    pub fn failing(err: WfpError) -> Self {
        Self {
            list_error: Some(err.clone()),
            add_error: Some(err.clone()),
            delete_error: Some(err),
            ..Default::default()
        }
    }
}

impl WfpBackend for MockWfpBackend {
    fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    fn list_filters(&self) -> Result<Vec<WfpRule>, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(self.rules.lock().unwrap().clone())
    }

    fn list_callouts(&self) -> Result<Vec<CalloutInfo>, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(self.callouts.lock().unwrap().clone())
    }

    fn list_layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(self.layers.lock().unwrap().clone())
    }

    fn list_sublayers(&self) -> Result<Vec<SubLayerInfo>, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(self.sublayers.lock().unwrap().clone())
    }

    fn get_filter_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(crate::security::parse_sddl(
            "Filter",
            key.to_string(),
            "O:SYG:SYD:(A;;GA;;;SY)(A;;0x000200e0;;;BA)",
        ))
    }

    fn get_sublayer_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(crate::security::parse_sddl(
            "SubLayer",
            key.to_string(),
            "O:SYG:SYD:(A;;GA;;;SY)(A;;SDWDWORC;;;BA)",
        ))
    }

    fn get_provider_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        if let Some(ref err) = self.list_error {
            return Err(err.clone());
        }
        Ok(crate::security::parse_sddl(
            "Provider",
            key.to_string(),
            "O:SYG:SYD:(A;;GA;;;SY)(A;;0x000200e0;;;BA)",
        ))
    }

    fn add_filter(&mut self, spec: &ValidatedRuleSpec) -> Result<CreatedRule, WfpError> {
        if let Some(ref err) = self.add_error {
            return Err(err.clone());
        }

        let id = self.next_id;
        self.next_id += 1;
        let key = generate_guid().to_string();

        let (prov_name, prov_key, default_sub_name, default_sub_key) = if self.dynamic {
            (
                MANAGER_DYNAMIC_PROVIDER_NAME,
                MANAGER_DYNAMIC_PROVIDER_KEY_STR,
                MANAGER_DYNAMIC_SUBLAYER_NAME,
                MANAGER_DYNAMIC_SUBLAYER_KEY_STR,
            )
        } else {
            (
                MANAGER_PROVIDER_NAME,
                MANAGER_PROVIDER_KEY_STR,
                MANAGER_SUBLAYER_NAME,
                MANAGER_SUBLAYER_KEY_STR,
            )
        };

        let (sub_name, sub_key) = match spec.sublayer_key {
            Some(custom_key) => {
                let key_str = custom_key.to_string();
                let looked_up = self
                    .sublayers
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|s| s.sublayer_key.eq_ignore_ascii_case(&key_str))
                    .map(|s| (s.display_name().to_string(), s.sublayer_key.clone()));
                looked_up.unwrap_or_else(|| (key_str.clone(), key_str))
            }
            None => (default_sub_name.to_string(), default_sub_key.to_string()),
        };

        let mut conditions = Vec::new();
        if let Some(ref app) = spec.app_path {
            conditions.push(WfpCondition {
                field: "ALE_APP_ID".into(),
                match_type: "==".into(),
                value: app.clone(),
                raw_value: None,
            });
        }
        if let Some(p) = spec.protocol.protocol_number() {
            conditions.push(WfpCondition {
                field: "IP_PROTOCOL".into(),
                match_type: "==".into(),
                value: format_ip_protocol(p),
                raw_value: None,
            });
        }
        if let Some(ref cidr) = spec.remote_cidr {
            let val = match *cidr {
                ParsedCidr::V4 { addr, mask } => format_ipv4_mask(addr, mask),
                ParsedCidr::V6 { addr, prefix_len } => format_ipv6_mask(addr, prefix_len),
            };
            conditions.push(WfpCondition {
                field: "IP_REMOTE_ADDRESS".into(),
                match_type: "==".into(),
                value: val,
                raw_value: None,
            });
        }
        for (field, port) in [
            ("IP_REMOTE_PORT", spec.remote_port),
            ("IP_LOCAL_PORT", spec.local_port),
        ] {
            match port {
                PortFilter::Any => {}
                PortFilter::Single(p) => conditions.push(WfpCondition {
                    field: field.into(),
                    match_type: "==".into(),
                    value: p.to_string(),
                    raw_value: None,
                }),
                PortFilter::Range { start, end } => conditions.push(WfpCondition {
                    field: field.into(),
                    match_type: "RANGE".into(),
                    value: format!("{}..={}", start, end),
                    raw_value: None,
                }),
            }
        }

        let mut flags = Vec::new();
        if spec.persistent && !self.dynamic {
            flags.push("PERSISTENT".to_string());
        }

        let rule = WfpRule {
            filter_id: id,
            filter_key: key.clone(),
            name: spec.name.clone(),
            description: spec.description.clone(),
            action: spec.action.as_str().to_string(),
            callout: None,
            callout_key: None,
            layer: spec.layer_display_name().to_string(),
            layer_key: "{00000000-0000-0000-0000-000000000000}".to_string(),
            sublayer: sub_name.to_string(),
            sublayer_key: sub_key.to_string(),
            provider: Some(prov_name.to_string()),
            provider_key: Some(prov_key.to_string()),
            weight: spec.weight.to_string(),
            effective_weight: spec.weight.to_string(),
            flags,
            conditions,
        };

        self.rules.lock().unwrap().push(rule);
        Ok(CreatedRule {
            filter_id: id,
            filter_key: key,
        })
    }

    fn delete_filter_by_key(&mut self, key: GuidKey) -> Result<(), WfpError> {
        if let Some(ref err) = self.delete_error {
            return Err(err.clone());
        }
        self.delete_calls.push(key);
        let key_str = key.to_string();
        let mut rules = self.rules.lock().unwrap();
        let before = rules.len();
        rules.retain(|r| !r.filter_key.eq_ignore_ascii_case(&key_str));
        if rules.len() == before {
            return Err(WfpError::NotFound(format!("Filter {}", key_str)));
        }
        Ok(())
    }
}
