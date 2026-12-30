use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::backend::WfpBackend;
use crate::error::WfpError;
use crate::model::{
    apply_query, export_rules_csv, export_rules_json, CalloutInfo, CreatedRule, FilterQuery,
    LayerInfo, NewRuleSpec, RuleSummary, SubLayerInfo, WfpRule,
};
use crate::resolve::GuidKey;
use crate::security::{RuleAclBundle, SecurityDescriptorInfo};

/// High-level manager owning a `WfpBackend` and caching the latest snapshot of rules, callouts, layers & sublayers.
pub struct WfpManager<B: WfpBackend> {
    backend: B,
    rules: Vec<WfpRule>,
    callouts: Vec<CalloutInfo>,
    layers: Vec<LayerInfo>,
    sublayers: Vec<SubLayerInfo>,
}

impl<B: WfpBackend> WfpManager<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            rules: Vec::new(),
            callouts: Vec::new(),
            layers: Vec::new(),
            sublayers: Vec::new(),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn replace_backend(&mut self, backend: B) {
        self.backend = backend;
        self.rules.clear();
        self.callouts.clear();
        self.layers.clear();
        self.sublayers.clear();
    }

    pub fn is_dynamic(&self) -> bool {
        self.backend.is_dynamic()
    }

    pub fn refresh(&mut self) -> Result<&[WfpRule], WfpError> {
        self.rules = self.backend.list_filters()?;
        self.callouts = self.backend.list_callouts().unwrap_or_default();
        self.layers = self.backend.list_layers().unwrap_or_default();
        self.sublayers = self.backend.list_sublayers().unwrap_or_default();
        Ok(&self.rules)
    }

    pub fn all_rules(&self) -> &[WfpRule] {
        &self.rules
    }

    pub fn all_callouts(&self) -> &[CalloutInfo] {
        &self.callouts
    }

    pub fn all_layers(&self) -> &[LayerInfo] {
        &self.layers
    }

    pub fn all_sublayers(&self) -> &[SubLayerInfo] {
        &self.sublayers
    }

    pub fn filter_callouts(&self, search: &str) -> Vec<&CalloutInfo> {
        self.callouts
            .iter()
            .filter(|c| c.matches_search(search))
            .collect()
    }

    pub fn filter_layers(&self, search: &str) -> Vec<&LayerInfo> {
        self.layers
            .iter()
            .filter(|l| l.matches_search(search))
            .collect()
    }

    pub fn filter_sublayers(&self, search: &str) -> Vec<&SubLayerInfo> {
        self.sublayers
            .iter()
            .filter(|s| s.matches_search(search))
            .collect()
    }

    pub fn rule_count_for_layer_key(&self, layer_key: &str) -> usize {
        self.rules
            .iter()
            .filter(|r| r.layer_key.eq_ignore_ascii_case(layer_key))
            .count()
    }

    pub fn rule_count_for_sublayer_key(&self, sublayer_key: &str) -> usize {
        self.rules
            .iter()
            .filter(|r| r.sublayer_key.eq_ignore_ascii_case(sublayer_key))
            .count()
    }

    pub fn rules_referencing_callout(&self, callout_key: &str) -> Vec<&WfpRule> {
        self.rules
            .iter()
            .filter(|r| {
                r.callout_key
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(callout_key))
            })
            .collect()
    }

    /// Queries Security Descriptors (ACL/SDDL) on demand for a rule plus its SubLayer & Provider.
    pub fn inspect_rule_acl(&self, rule: &WfpRule) -> RuleAclBundle {
        let filter_acl = GuidKey::parse(&rule.filter_key)
            .map_err(WfpError::Validation)
            .and_then(|k| self.backend.get_filter_security(k))
            .map_err(|e| e.to_string());

        let sublayer_acl = if !rule.sublayer_key.trim().is_empty() {
            Some(
                GuidKey::parse(&rule.sublayer_key)
                    .map_err(WfpError::Validation)
                    .and_then(|k| self.backend.get_sublayer_security(k))
                    .map_err(|e| e.to_string()),
            )
        } else {
            None
        };

        let provider_acl = rule.provider_key.as_deref().map(|pk| {
            GuidKey::parse(pk)
                .map_err(WfpError::Validation)
                .and_then(|k| self.backend.get_provider_security(k))
                .map_err(|e| e.to_string())
        });

        RuleAclBundle {
            filter_key: rule.filter_key.clone(),
            filter_acl,
            sublayer_acl,
            provider_acl,
        }
    }

    pub fn inspect_sublayer_acl(&self, sublayer_key: &str) -> Result<SecurityDescriptorInfo, String> {
        GuidKey::parse(sublayer_key)
            .map_err(WfpError::Validation)
            .and_then(|k| self.backend.get_sublayer_security(k))
            .map_err(|e| e.to_string())
    }

    pub fn query(&self, query: &FilterQuery) -> Vec<&WfpRule> {
        apply_query(&self.rules, query)
    }

    pub fn summary(&self) -> RuleSummary {
        RuleSummary::from_rules(&self.rules)
    }

    pub fn summary_for(&self, query: &FilterQuery) -> RuleSummary {
        let filtered = self.query(query);
        RuleSummary::from_rules(filtered)
    }

    pub fn distinct_layers(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|r| r.layer.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn distinct_sublayers(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|r| r.sublayer.clone())
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn distinct_providers(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter_map(|r| r.provider.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn export_json_to_file(&self, query: &FilterQuery, path: &Path) -> Result<usize, WfpError> {
        let filtered = self.query(query);
        let content = export_rules_json(&filtered);
        fs::write(path, content).map_err(|e| WfpError::Io(e.to_string()))?;
        Ok(filtered.len())
    }

    pub fn export_csv_to_file(&self, query: &FilterQuery, path: &Path) -> Result<usize, WfpError> {
        let filtered = self.query(query);
        let content = export_rules_csv(&filtered);
        fs::write(path, content).map_err(|e| WfpError::Io(e.to_string()))?;
        Ok(filtered.len())
    }

    pub fn export_sublayer_json_to_file(
        &self,
        sublayer_key: &str,
        path: &Path,
    ) -> Result<usize, WfpError> {
        let filtered: Vec<&WfpRule> = self
            .rules
            .iter()
            .filter(|r| r.sublayer_key.eq_ignore_ascii_case(sublayer_key))
            .collect();
        let content = export_rules_json(&filtered);
        fs::write(path, content).map_err(|e| WfpError::Io(e.to_string()))?;
        Ok(filtered.len())
    }

    pub fn export_sublayer_csv_to_file(
        &self,
        sublayer_key: &str,
        path: &Path,
    ) -> Result<usize, WfpError> {
        let filtered: Vec<&WfpRule> = self
            .rules
            .iter()
            .filter(|r| r.sublayer_key.eq_ignore_ascii_case(sublayer_key))
            .collect();
        let content = export_rules_csv(&filtered);
        fs::write(path, content).map_err(|e| WfpError::Io(e.to_string()))?;
        Ok(filtered.len())
    }

    // ========================================================================
    // Stage 2: Safe Managed Rule Operations
    // ========================================================================

    /// Validates `spec`, creates the rule inside our isolated Provider/SubLayer,
    /// and refreshes the rule cache.
    pub fn add_rule(&mut self, spec: &NewRuleSpec) -> Result<CreatedRule, WfpError> {
        let validated = spec.validate(self.backend.is_dynamic())?;
        let created = self.backend.add_filter(&validated)?;
        let _ = self.refresh();
        Ok(created)
    }

    /// Safely deletes a rule ONLY IF it belongs to `wfp-manager`'s own Provider/SubLayer.
    /// System and third-party rules are strictly protected from accidental deletion.
    pub fn delete_managed_rule(&mut self, filter_key: &str) -> Result<(), WfpError> {
        let target = self
            .rules
            .iter()
            .find(|r| r.filter_key.eq_ignore_ascii_case(filter_key))
            .ok_or_else(|| WfpError::NotFound(format!("Không tìm thấy rule {}", filter_key)))?;

        if !target.is_managed() {
            return Err(WfpError::ProtectedRule(format!(
                "Rule '{}' ({}) thuộc '{}' — chỉ được phép xóa rule do WFP Manager tạo.",
                target.display_name(),
                target.filter_key,
                target.sublayer
            )));
        }

        let guid = GuidKey::parse(&target.filter_key).map_err(WfpError::Validation)?;
        self.backend.delete_filter_by_key(guid)?;
        let _ = self.refresh();
        Ok(())
    }

    /// Deletes all rules owned by `wfp-manager` currently visible in the cache.
    pub fn delete_all_managed_rules(&mut self) -> Result<usize, WfpError> {
        let managed_keys: Vec<String> = self
            .rules
            .iter()
            .filter(|r| r.is_managed())
            .map(|r| r.filter_key.clone())
            .collect();

        let mut deleted = 0usize;
        for key in managed_keys {
            let guid = GuidKey::parse(&key).map_err(WfpError::Validation)?;
            self.backend.delete_filter_by_key(guid)?;
            deleted += 1;
        }
        let _ = self.refresh();
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockWfpBackend;
    use crate::model::{
        ActionFilter, PortFilter, ProtocolFilter, RuleAction, RuleDirection, WfpCondition,
    };

    fn make_sys_rule(id: u64, action: &str, layer: &str, provider: Option<&str>) -> WfpRule {
        WfpRule {
            filter_id: id,
            filter_key: format!("{{00000000-0000-0000-0000-{:012}}}", id),
            name: format!("Rule {}", id),
            description: String::new(),
            action: action.to_string(),
            callout: None,
            callout_key: None,
            layer: layer.to_string(),
            layer_key: "{11111111-1111-1111-1111-111111111111}".to_string(),
            sublayer: "WFP Built-in MPSSVC Windows Firewall Sublayer".to_string(),
            sublayer_key: "{22222222-2222-2222-2222-222222222222}".to_string(),
            provider: provider.map(str::to_string),
            provider_key: None,
            weight: "1".to_string(),
            effective_weight: "1".to_string(),
            flags: vec![],
            conditions: vec![WfpCondition {
                field: "IP_PROTOCOL".to_string(),
                match_type: "==".to_string(),
                value: "6 (TCP)".to_string(),
                raw_value: None,
            }],
        }
    }

    #[test]
    fn manager_refreshes_queries_and_summarizes() {
        let backend = MockWfpBackend::with_rules(vec![
            make_sys_rule(1, "PERMIT", "ALE Connect v4", Some("Microsoft")),
            make_sys_rule(2, "BLOCK", "ALE Receive v4", Some("Custom")),
            make_sys_rule(3, "BLOCK", "ALE Connect v4", None),
        ]);

        let mut mgr = WfpManager::new(backend);
        assert!(mgr.all_rules().is_empty());
        assert_eq!(mgr.refresh().unwrap().len(), 3);
        assert_eq!(mgr.distinct_layers(), vec!["ALE Connect v4", "ALE Receive v4"]);
        assert_eq!(mgr.distinct_providers(), vec!["Custom", "Microsoft"]);

        let q = FilterQuery {
            action: ActionFilter::Block,
            ..Default::default()
        };
        assert_eq!(mgr.query(&q).len(), 2);
        assert_eq!(mgr.summary().block, 2);
        assert_eq!(mgr.summary_for(&q).total, 2);
    }

    #[test]
    fn manager_propagates_access_denied() {
        let backend = MockWfpBackend::failing(WfpError::win32("FwpmFilterEnum0", 5));
        let mut mgr = WfpManager::new(backend);
        let err = mgr.refresh().unwrap_err();
        assert!(err.is_access_denied());
    }

    #[test]
    fn manager_blocks_deletion_of_system_rules() {
        let sys_rule = make_sys_rule(100, "PERMIT", "ALE Connect v4", Some("Microsoft"));
        let sys_key = sys_rule.filter_key.clone();
        let mut mgr = WfpManager::new(MockWfpBackend::with_rules(vec![sys_rule]));
        mgr.refresh().unwrap();

        let err = mgr.delete_managed_rule(&sys_key).unwrap_err();
        assert!(matches!(err, WfpError::ProtectedRule(_)));
        assert!(
            mgr.backend().delete_calls.is_empty(),
            "Backend delete must NEVER be called for system rules"
        );
        assert_eq!(mgr.all_rules().len(), 1);
    }

    #[test]
    fn manager_adds_lists_and_deletes_managed_rules_safely() {
        let sys_rule = make_sys_rule(1, "PERMIT", "ALE Connect v4", Some("Microsoft"));
        let mut mgr = WfpManager::new(MockWfpBackend::with_rules(vec![sys_rule]));
        mgr.refresh().unwrap();

        let spec = NewRuleSpec {
            name: "Block Example Port".into(),
            description: "Unit test rule".into(),
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            protocol: ProtocolFilter::Tcp,
            remote_cidr: Some("192.0.2.0/24".into()),
            remote_port: PortFilter::Range {
                start: 8000,
                end: 8080,
            },
            ..Default::default()
        };

        let created = mgr.add_rule(&spec).unwrap();
        assert_eq!(mgr.all_rules().len(), 2);
        assert_eq!(mgr.summary().managed, 1);

        let managed = mgr.query(&FilterQuery {
            managed_only: true,
            ..Default::default()
        });
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].filter_key, created.filter_key);
        assert_eq!(managed[0].conditions.len(), 3);

        // Delete our managed rule succeeds, leaving the system rule untouched.
        mgr.delete_managed_rule(&created.filter_key).unwrap();
        assert_eq!(mgr.all_rules().len(), 1);
        assert_eq!(mgr.summary().managed, 0);

        // Deleting an unknown key returns NotFound.
        assert!(matches!(
            mgr.delete_managed_rule("{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"),
            Err(WfpError::NotFound(_))
        ));
    }

    #[test]
    fn manager_delete_all_managed_preserves_system_rules() {
        let sys_rule = make_sys_rule(1, "PERMIT", "ALE Connect v4", Some("Microsoft"));
        let mut mgr = WfpManager::new(MockWfpBackend::with_rules(vec![sys_rule]));
        mgr.refresh().unwrap();

        for i in 0..3 {
            mgr.add_rule(&NewRuleSpec {
                name: format!("Temp {}", i),
                remote_cidr: Some(format!("192.0.2.{}", i + 1)),
                ..Default::default()
            })
            .unwrap();
        }
        assert_eq!(mgr.all_rules().len(), 4);
        assert_eq!(mgr.summary().managed, 3);

        let removed = mgr.delete_all_managed_rules().unwrap();
        assert_eq!(removed, 3);
        assert_eq!(mgr.all_rules().len(), 1);
        assert_eq!(mgr.summary().managed, 0);
    }

    #[test]
    fn manager_adds_and_deletes_managed_rule_in_custom_sublayer() {
        let sys_sublayer_key = "{22222222-2222-2222-2222-222222222222}";
        let sys_rule = make_sys_rule(1, "PERMIT", "ALE Connect v4", Some("Microsoft"));
        let backend = MockWfpBackend::with_rules(vec![sys_rule]);
        backend.sublayers.lock().unwrap().push(SubLayerInfo {
            sublayer_key: sys_sublayer_key.into(),
            name: "WFP Built-in MPSSVC Windows Firewall Sublayer".into(),
            description: String::new(),
            provider: Some("Microsoft".into()),
            provider_key: None,
            weight: 0x8000,
            flags: vec!["PERSISTENT".into()],
        });

        let mut mgr = WfpManager::new(backend);
        mgr.refresh().unwrap();

        let created = mgr
            .add_rule(&NewRuleSpec {
                name: "Custom Sublayer Rule".into(),
                remote_cidr: Some("192.0.2.42".into()),
                sublayer_key: Some(sys_sublayer_key.into()),
                ..Default::default()
            })
            .unwrap();

        let added = mgr
            .all_rules()
            .iter()
            .find(|r| r.filter_key == created.filter_key)
            .unwrap();
        assert_eq!(added.sublayer_key, sys_sublayer_key);
        assert_eq!(
            added.sublayer,
            "WFP Built-in MPSSVC Windows Firewall Sublayer"
        );
        assert!(added.is_managed());

        // Safe delete removes only our rule and keeps the existing rule in the same sublayer.
        mgr.delete_managed_rule(&created.filter_key).unwrap();
        assert_eq!(mgr.all_rules().len(), 1);
        assert_eq!(mgr.all_rules()[0].filter_id, 1);
    }
}
