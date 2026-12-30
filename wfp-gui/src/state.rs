use std::path::Path;

#[cfg(test)]
use wfp_core::ActionFilter;
use wfp_core::{
    diff_snapshots, load_snapshot_from_file, CalloutInfo, DiffOptions, DiffReport, DiffStatus,
    FilterQuery, IpVersion, LayerInfo, LayerKind, NewRuleSpec, PortFilter, ProtocolFilter,
    RuleAclBundle, RuleAction, RuleDiffEntry, RuleDirection, RuleSnapshot, RuleSummary, SecurityDescriptorInfo,
    SortColumn, SortOrder, SubLayerInfo, WfpBackend, WfpManager, WfpRule,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Banner {
    Info(String),
    Error(String),
    AccessDenied(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveTab {
    #[default]
    AllRules,
    ManagedRules,
    Callouts,
    Layers,
    CompareRules,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LayerViewMode {
    #[default]
    SubLayers,
    Layers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffStatusFilter {
    #[default]
    DifferencesOnly,
    All,
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl DiffStatusFilter {
    pub fn matches(&self, status: DiffStatus) -> bool {
        match self {
            Self::All => true,
            Self::DifferencesOnly => status != DiffStatus::Unchanged,
            Self::Added => status == DiffStatus::Added,
            Self::Removed => status == DiffStatus::Removed,
            Self::Modified => status == DiffStatus::Modified,
            Self::Unchanged => status == DiffStatus::Unchanged,
        }
    }
}

/// Pure, GPU-independent state for the "So sánh 2 file WFP" tab.
#[derive(Debug, Clone, Default)]
pub struct CompareState {
    pub snapshot_a: Option<RuleSnapshot>,
    pub snapshot_b: Option<RuleSnapshot>,
    pub options: DiffOptions,
    pub report: Option<DiffReport>,
    pub status_filter: DiffStatusFilter,
    pub search: String,
    pub selected_entry_idx: Option<usize>,
}

impl CompareState {
    pub fn load_a_file(&mut self, path: &Path) -> Result<String, String> {
        let snap = load_snapshot_from_file(path).map_err(|e| e.to_string())?;
        let msg = format!(
            "Đã nạp Nguồn A: '{}' ({} rules).",
            snap.label,
            snap.rules.len()
        );
        self.snapshot_a = Some(snap);
        self.recompute();
        Ok(msg)
    }

    pub fn load_b_file(&mut self, path: &Path) -> Result<String, String> {
        let snap = load_snapshot_from_file(path).map_err(|e| e.to_string())?;
        let msg = format!(
            "Đã nạp Nguồn B: '{}' ({} rules).",
            snap.label,
            snap.rules.len()
        );
        self.snapshot_b = Some(snap);
        self.recompute();
        Ok(msg)
    }

    pub fn load_a_live(&mut self, rules: Vec<WfpRule>) -> String {
        let count = rules.len();
        self.snapshot_a = Some(RuleSnapshot::new("Live trên máy (A)", rules));
        self.recompute();
        format!("Đã lấy {} rules Live làm Nguồn A.", count)
    }

    pub fn load_b_live(&mut self, rules: Vec<WfpRule>) -> String {
        let count = rules.len();
        self.snapshot_b = Some(RuleSnapshot::new("Live trên máy (B)", rules));
        self.recompute();
        format!("Đã lấy {} rules Live làm Nguồn B.", count)
    }

    pub fn swap(&mut self) {
        std::mem::swap(&mut self.snapshot_a, &mut self.snapshot_b);
        self.recompute();
    }

    pub fn recompute(&mut self) {
        self.selected_entry_idx = None;
        if let (Some(ref a), Some(ref b)) = (&self.snapshot_a, &self.snapshot_b) {
            self.report = Some(diff_snapshots(a, b, self.options));
        } else {
            self.report = None;
        }
    }

    pub fn filtered_entries(&self) -> Vec<(usize, &RuleDiffEntry)> {
        let Some(ref report) = self.report else {
            return Vec::new();
        };
        report
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                self.status_filter.matches(e.status) && e.matches_search(&self.search)
            })
            .collect()
    }

    pub fn selected_entry(&self) -> Option<&RuleDiffEntry> {
        let idx = self.selected_entry_idx?;
        self.report.as_ref()?.entries.get(idx)
    }

    pub fn export_markdown(&self, path: &Path) -> Result<String, String> {
        let report = self
            .report
            .as_ref()
            .ok_or_else(|| "Chưa có kết quả so sánh để xuất.".to_string())?;
        report.save_markdown(path).map_err(|e| e.to_string())?;
        Ok(format!("Đã xuất báo cáo Markdown: {}", path.display()))
    }

    pub fn export_json(&self, path: &Path) -> Result<String, String> {
        let report = self
            .report
            .as_ref()
            .ok_or_else(|| "Chưa có kết quả so sánh để xuất.".to_string())?;
        report.save_json(path).map_err(|e| e.to_string())?;
        Ok(format!("Đã xuất báo cáo Diff JSON: {}", path.display()))
    }
}

/// Editable string-backed form state for the "Add Rule" dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddRuleForm {
    pub open: bool,
    pub name: String,
    pub description: String,
    pub action: RuleAction,
    pub layer_kind: LayerKind,
    pub direction: RuleDirection,
    pub ip_version: IpVersion,
    pub protocol: ProtocolFilter,
    pub app_path: String,
    pub remote_cidr: String,
    pub remote_port: String,
    pub local_port: String,
    pub weight: u8,
    pub persistent: bool,
    /// Empty string means WFP Manager's default SubLayer for the active session mode.
    pub sublayer_key: String,
    pub validation_error: Option<String>,
}

impl Default for AddRuleForm {
    fn default() -> Self {
        Self {
            open: false,
            name: String::new(),
            description: String::new(),
            action: RuleAction::Block,
            layer_kind: LayerKind::AleAuth,
            direction: RuleDirection::Outbound,
            ip_version: IpVersion::Ipv4,
            protocol: ProtocolFilter::Any,
            app_path: String::new(),
            remote_cidr: String::new(),
            remote_port: String::new(),
            local_port: String::new(),
            weight: 10,
            persistent: false,
            sublayer_key: String::new(),
            validation_error: None,
        }
    }
}

impl AddRuleForm {
    pub fn reset_and_open(&mut self) {
        *self = Self {
            open: true,
            ..Default::default()
        };
    }

    pub fn reset_and_open_with_sublayer(&mut self, sublayer_key: &str) {
        *self = Self {
            open: true,
            sublayer_key: sublayer_key.trim().to_string(),
            ..Default::default()
        };
    }

    pub fn to_spec(&self) -> Result<NewRuleSpec, String> {
        let remote_port = PortFilter::parse(&self.remote_port)?;
        let local_port = PortFilter::parse(&self.local_port)?;
        let sublayer_key = if self.sublayer_key.trim().is_empty() {
            None
        } else {
            Some(self.sublayer_key.trim().to_string())
        };

        Ok(NewRuleSpec {
            name: self.name.clone(),
            description: self.description.clone(),
            action: self.action,
            layer_kind: self.layer_kind,
            direction: self.direction,
            ip_version: self.ip_version,
            protocol: self.protocol,
            app_path: if self.app_path.trim().is_empty() {
                None
            } else {
                Some(self.app_path.trim().to_string())
            },
            remote_cidr: if self.remote_cidr.trim().is_empty() {
                None
            } else {
                Some(self.remote_cidr.trim().to_string())
            },
            remote_port,
            local_port,
            weight: self.weight,
            persistent: self.persistent,
            sublayer_key,
        })
    }
}

/// Pure, GPU-independent UI state covering Stage 1 (Viewing/Export),
/// Stage 2 (Safe Managed Rule CRUD), and Snapshot Diff comparison.
pub struct ViewerState<B: WfpBackend> {
    pub manager: WfpManager<B>,
    pub tab: ActiveTab,
    pub query: FilterQuery,
    pub selected_filter_key: Option<String>,
    pub banner: Option<Banner>,
    pub show_summary_drawer: bool,
    pub add_form: AddRuleForm,
    pub pending_delete_key: Option<String>,
    pub pending_delete_all: bool,
    pub compare: CompareState,
    pub callout_search: String,
    pub selected_callout_key: Option<String>,
    pub layer_view_mode: LayerViewMode,
    pub layer_search: String,
    pub selected_layer_key: Option<String>,
    pub selected_sublayer_key: Option<String>,
    pub loaded_rule_acl: Option<RuleAclBundle>,
    pub loaded_sublayer_acl: Option<(String, Result<SecurityDescriptorInfo, String>)>,
}

impl<B: WfpBackend> ViewerState<B> {
    pub fn new(backend: B) -> Self {
        let mut state = Self {
            manager: WfpManager::new(backend),
            tab: ActiveTab::AllRules,
            query: FilterQuery::default(),
            selected_filter_key: None,
            banner: None,
            show_summary_drawer: false,
            add_form: AddRuleForm::default(),
            pending_delete_key: None,
            pending_delete_all: false,
            compare: CompareState::default(),
            callout_search: String::new(),
            selected_callout_key: None,
            layer_view_mode: LayerViewMode::SubLayers,
            layer_search: String::new(),
            selected_layer_key: None,
            selected_sublayer_key: None,
            loaded_rule_acl: None,
            loaded_sublayer_acl: None,
        };
        state.refresh();
        state
    }

    pub fn load_acl_for_selected_rule(&mut self) {
        let Some(rule) = self.selected_rule().cloned() else {
            return;
        };
        let bundle = self.manager.inspect_rule_acl(&rule);
        self.loaded_rule_acl = Some(bundle);
    }

    pub fn current_rule_acl(&self, filter_key: &str) -> Option<&RuleAclBundle> {
        self.loaded_rule_acl
            .as_ref()
            .filter(|b| b.filter_key.eq_ignore_ascii_case(filter_key))
    }

    pub fn load_acl_for_selected_sublayer(&mut self) {
        let Some(key) = self.selected_sublayer_key.clone() else {
            return;
        };
        let res = self.manager.inspect_sublayer_acl(&key);
        self.loaded_sublayer_acl = Some((key, res));
    }

    pub fn current_sublayer_acl(&self, sublayer_key: &str) -> Option<&Result<SecurityDescriptorInfo, String>> {
        self.loaded_sublayer_acl
            .as_ref()
            .filter(|(k, _)| k.eq_ignore_ascii_case(sublayer_key))
            .map(|(_, r)| r)
    }

    pub fn set_tab(&mut self, tab: ActiveTab) {
        self.tab = tab;
        if matches!(tab, ActiveTab::AllRules | ActiveTab::ManagedRules) {
            self.query.managed_only = matches!(tab, ActiveTab::ManagedRules);
        }
    }

    pub fn filtered_callouts(&self) -> Vec<&CalloutInfo> {
        self.manager.filter_callouts(&self.callout_search)
    }

    pub fn selected_callout(&self) -> Option<&CalloutInfo> {
        let key = self.selected_callout_key.as_deref()?;
        self.manager
            .all_callouts()
            .iter()
            .find(|c| c.callout_key.eq_ignore_ascii_case(key))
    }

    pub fn jump_to_rules_for_callout(&mut self, callout_key: &str) {
        self.tab = ActiveTab::AllRules;
        self.query = FilterQuery {
            search: callout_key.to_string(),
            ..Default::default()
        };
    }

    pub fn filtered_layers(&self) -> Vec<&LayerInfo> {
        self.manager.filter_layers(&self.layer_search)
    }

    pub fn filtered_sublayers(&self) -> Vec<&SubLayerInfo> {
        self.manager.filter_sublayers(&self.layer_search)
    }

    pub fn selected_layer(&self) -> Option<&LayerInfo> {
        let key = self.selected_layer_key.as_deref()?;
        self.manager
            .all_layers()
            .iter()
            .find(|l| l.layer_key.eq_ignore_ascii_case(key))
    }

    pub fn selected_sublayer(&self) -> Option<&SubLayerInfo> {
        let key = self.selected_sublayer_key.as_deref()?;
        self.manager
            .all_sublayers()
            .iter()
            .find(|s| s.sublayer_key.eq_ignore_ascii_case(key))
    }

    pub fn jump_to_rules_for_layer(&mut self, layer_name: &str) {
        self.tab = ActiveTab::AllRules;
        self.query = FilterQuery {
            layer: Some(layer_name.to_string()),
            ..Default::default()
        };
    }

    pub fn jump_to_rules_for_sublayer(&mut self, sublayer_name: &str) {
        self.tab = ActiveTab::AllRules;
        self.query = FilterQuery {
            sublayer: Some(sublayer_name.to_string()),
            ..Default::default()
        };
    }

    pub fn refresh(&mut self) {
        match self.manager.refresh() {
            Ok(rules) => {
                let count = rules.len();
                let filter_missing = self
                    .selected_filter_key
                    .as_deref()
                    .is_some_and(|key| !rules.iter().any(|r| r.filter_key == key));
                if filter_missing {
                    self.selected_filter_key = None;
                }
                let callout_count = self.manager.all_callouts().len();
                if let Some(ref ckey) = self.selected_callout_key {
                    if !self
                        .manager
                        .all_callouts()
                        .iter()
                        .any(|c| c.callout_key.eq_ignore_ascii_case(ckey))
                    {
                        self.selected_callout_key = None;
                    }
                }
                self.banner = Some(Banner::Info(format!(
                    "Đã tải {} WFP rules và {} callouts.",
                    count, callout_count
                )));
            }
            Err(err) => {
                if err.is_access_denied() {
                    self.banner = Some(Banner::AccessDenied(format!(
                        "{} — Hãy chạy ứng dụng với quyền Administrator (Run as administrator).",
                        err
                    )));
                } else {
                    self.banner = Some(Banner::Error(err.to_string()));
                }
            }
        }
    }

    pub fn filtered_rules(&self) -> Vec<&WfpRule> {
        self.manager.query(&self.query)
    }

    pub fn selected_rule(&self) -> Option<&WfpRule> {
        let key = self.selected_filter_key.as_deref()?;
        self.manager
            .all_rules()
            .iter()
            .find(|r| r.filter_key == key)
    }

    pub fn toggle_sort(&mut self, col: SortColumn) {
        if self.query.sort_by == col {
            self.query.sort_order = self.query.sort_order.toggle();
        } else {
            self.query.sort_by = col;
            self.query.sort_order = SortOrder::Asc;
        }
    }

    pub fn clear_filters(&mut self) {
        let sort_by = self.query.sort_by;
        let sort_order = self.query.sort_order;
        let managed_only = matches!(self.tab, ActiveTab::ManagedRules);
        self.query = FilterQuery {
            managed_only,
            sort_by,
            sort_order,
            ..Default::default()
        };
    }

    pub fn summary_all(&self) -> RuleSummary {
        self.manager.summary()
    }

    pub fn summary_filtered(&self) -> RuleSummary {
        self.manager.summary_for(&self.query)
    }

    #[cfg(test)]
    pub fn set_action_filter(&mut self, action: ActionFilter) {
        self.query.action = action;
    }

    pub fn export_json(&mut self, path: &Path) {
        match self.manager.export_json_to_file(&self.query, path) {
            Ok(n) => {
                self.banner = Some(Banner::Info(format!(
                    "Đã xuất {} rules ra JSON: {}",
                    n,
                    path.display()
                )));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(format!("Xuất JSON thất bại: {}", err)));
            }
        }
    }

    pub fn export_csv(&mut self, path: &Path) {
        match self.manager.export_csv_to_file(&self.query, path) {
            Ok(n) => {
                self.banner = Some(Banner::Info(format!(
                    "Đã xuất {} rules ra CSV: {}",
                    n,
                    path.display()
                )));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(format!("Xuất CSV thất bại: {}", err)));
            }
        }
    }

    pub fn export_sublayer_json(&mut self, sublayer_key: &str, sublayer_name: &str, path: &Path) {
        match self.manager.export_sublayer_json_to_file(sublayer_key, path) {
            Ok(n) => {
                self.banner = Some(Banner::Info(format!(
                    "Đã xuất {} rules của SubLayer '{}' ra JSON: {}",
                    n,
                    sublayer_name,
                    path.display()
                )));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(format!(
                    "Xuất JSON theo SubLayer thất bại: {}",
                    err
                )));
            }
        }
    }

    pub fn export_sublayer_csv(&mut self, sublayer_key: &str, sublayer_name: &str, path: &Path) {
        match self.manager.export_sublayer_csv_to_file(sublayer_key, path) {
            Ok(n) => {
                self.banner = Some(Banner::Info(format!(
                    "Đã xuất {} rules của SubLayer '{}' ra CSV: {}",
                    n,
                    sublayer_name,
                    path.display()
                )));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(format!(
                    "Xuất CSV theo SubLayer thất bại: {}",
                    err
                )));
            }
        }
    }

    pub fn submit_add_form(&mut self) -> bool {
        let spec = match self.add_form.to_spec() {
            Ok(s) => s,
            Err(msg) => {
                self.add_form.validation_error = Some(msg);
                return false;
            }
        };

        match self.manager.add_rule(&spec) {
            Ok(created) => {
                self.add_form.open = false;
                self.add_form.validation_error = None;
                self.selected_filter_key = Some(created.filter_key.clone());
                self.banner = Some(Banner::Info(format!(
                    "Đã thêm rule '{}' (ID #{}).",
                    spec.name.trim(),
                    created.filter_id
                )));
                true
            }
            Err(err) => {
                let mut msg = err.to_string();
                if err.is_access_denied() && spec.sublayer_key.is_some() {
                    msg.push_str("\nGợi ý: SubLayer đích có thể bị khóa ACL. Hãy kiểm tra ACL trong tab Layers/SubLayers hoặc dùng SubLayer mặc định của WFP Manager.");
                }
                self.add_form.validation_error = Some(msg);
                false
            }
        }
    }

    pub fn request_delete(&mut self, filter_key: &str) {
        if let Some(rule) = self
            .manager
            .all_rules()
            .iter()
            .find(|r| r.filter_key.eq_ignore_ascii_case(filter_key))
        {
            if !rule.is_managed() {
                self.banner = Some(Banner::Error(format!(
                    "Không thể xóa rule hệ thống '{}'. Chỉ được phép xóa rule do WFP Manager tạo.",
                    rule.display_name()
                )));
                return;
            }
            self.pending_delete_key = Some(rule.filter_key.clone());
        }
    }

    pub fn confirm_delete(&mut self) {
        let Some(key) = self.pending_delete_key.take() else {
            return;
        };
        match self.manager.delete_managed_rule(&key) {
            Ok(()) => {
                if self.selected_filter_key.as_deref() == Some(key.as_str()) {
                    self.selected_filter_key = None;
                }
                self.banner = Some(Banner::Info(format!("Đã xóa rule {}.", key)));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(err.to_string()));
            }
        }
    }

    pub fn confirm_delete_all_managed(&mut self) {
        self.pending_delete_all = false;
        match self.manager.delete_all_managed_rules() {
            Ok(n) => {
                if let Some(ref key) = self.selected_filter_key {
                    if !self
                        .manager
                        .all_rules()
                        .iter()
                        .any(|r| r.filter_key == *key)
                    {
                        self.selected_filter_key = None;
                    }
                }
                self.banner = Some(Banner::Info(format!(
                    "Đã xóa toàn bộ {} rules do WFP Manager tạo.",
                    n
                )));
            }
            Err(err) => {
                self.banner = Some(Banner::Error(err.to_string()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wfp_core::{MockWfpBackend, WfpCondition, WfpError};

    fn dummy_rule(id: u64, action: &str, name: &str, layer: &str) -> WfpRule {
        WfpRule {
            filter_id: id,
            filter_key: format!("{{00000000-0000-0000-0000-{:012}}}", id),
            name: name.to_string(),
            description: String::new(),
            action: action.to_string(),
            callout: None,
            callout_key: None,
            layer: layer.to_string(),
            layer_key: "{11111111-1111-1111-1111-111111111111}".to_string(),
            sublayer: "MPSSVC".to_string(),
            sublayer_key: "{22222222-2222-2222-2222-222222222222}".to_string(),
            provider: Some("Microsoft Corporation".to_string()),
            provider_key: None,
            weight: "5".to_string(),
            effective_weight: "5".to_string(),
            flags: vec!["INDEXED".to_string()],
            conditions: vec![WfpCondition {
                field: "IP_PROTOCOL".to_string(),
                match_type: "==".to_string(),
                value: "6 (TCP)".to_string(),
                raw_value: None,
            }],
        }
    }

    #[test]
    fn viewer_state_loads_filters_sorts_and_selects() {
        let backend = MockWfpBackend::with_rules(vec![
            dummy_rule(20, "PERMIT", "Beta", "ALE Connect v4"),
            dummy_rule(10, "BLOCK", "Alpha", "ALE Receive v4"),
        ]);
        let mut st = ViewerState::new(backend);
        assert_eq!(st.filtered_rules().len(), 2);
        assert!(matches!(st.banner, Some(Banner::Info(_))));

        st.toggle_sort(SortColumn::Name);
        assert_eq!(st.filtered_rules()[0].name, "Alpha");
        st.toggle_sort(SortColumn::Name);
        assert_eq!(st.filtered_rules()[0].name, "Beta");

        st.set_action_filter(ActionFilter::Block);
        assert_eq!(st.filtered_rules().len(), 1);
        assert_eq!(st.filtered_rules()[0].filter_id, 10);

        let key = st.filtered_rules()[0].filter_key.clone();
        st.selected_filter_key = Some(key);
        assert_eq!(st.selected_rule().unwrap().name, "Alpha");

        st.clear_filters();
        assert_eq!(st.filtered_rules().len(), 2);
        assert_eq!(st.query.sort_by, SortColumn::Name);
    }

    #[test]
    fn viewer_state_sets_access_denied_banner() {
        let backend = MockWfpBackend::failing(WfpError::win32("FwpmFilterCreateEnumHandle0", 5));
        let st = ViewerState::new(backend);
        assert!(matches!(st.banner, Some(Banner::AccessDenied(_))));
        assert!(st.filtered_rules().is_empty());
    }

    #[test]
    fn viewer_state_exports_json_and_csv() {
        let backend = MockWfpBackend::with_rules(vec![dummy_rule(
            1,
            "BLOCK",
            "Test Export",
            "ALE Connect v4",
        )]);
        let mut st = ViewerState::new(backend);
        let dir = std::env::temp_dir();
        let json_path = dir.join("wfp_gui_test_export.json");
        let csv_path = dir.join("wfp_gui_test_export.csv");

        st.export_json(&json_path);
        assert!(matches!(st.banner, Some(Banner::Info(_))));
        let json_body = std::fs::read_to_string(&json_path).unwrap();
        assert!(json_body.contains("Test Export"));

        st.export_csv(&csv_path);
        let csv_body = std::fs::read_to_string(&csv_path).unwrap();
        assert!(csv_body.contains("Test Export"));

        let _ = std::fs::remove_file(json_path);
        let _ = std::fs::remove_file(csv_path);
    }

    #[test]
    fn stage2_form_validation_add_and_safe_delete_flow() {
        let sys = dummy_rule(1, "PERMIT", "System Rule", "ALE Connect v4");
        let sys_key = sys.filter_key.clone();
        let mut st = ViewerState::new(MockWfpBackend::with_rules(vec![sys]));

        st.request_delete(&sys_key);
        assert!(st.pending_delete_key.is_none());
        assert!(matches!(st.banner, Some(Banner::Error(_))));

        st.add_form.reset_and_open();
        st.add_form.name = "Bad Blanket Block".into();
        assert!(!st.submit_add_form());
        assert!(st.add_form.open);
        assert!(st.add_form.validation_error.is_some());

        st.add_form.protocol = ProtocolFilter::Tcp;
        st.add_form.remote_port = "not_a_port".into();
        assert!(!st.submit_add_form());
        assert!(st.add_form.validation_error.is_some());

        st.add_form.remote_cidr = "192.0.2.10/32".into();
        st.add_form.remote_port = "443".into();
        assert!(st.submit_add_form());
        assert!(!st.add_form.open);
        assert_eq!(st.summary_all().managed, 1);

        st.set_tab(ActiveTab::ManagedRules);
        assert_eq!(st.filtered_rules().len(), 1);
        let created_key = st.filtered_rules()[0].filter_key.clone();

        st.request_delete(&created_key);
        assert_eq!(st.pending_delete_key.as_deref(), Some(created_key.as_str()));
        st.confirm_delete();
        assert_eq!(st.summary_all().managed, 0);
        assert_eq!(st.manager.all_rules().len(), 1);
    }

    #[test]
    fn stage2_delete_all_managed_cleans_only_custom_rules() {
        let sys = dummy_rule(1, "PERMIT", "System Rule", "ALE Connect v4");
        let mut st = ViewerState::new(MockWfpBackend::with_rules(vec![sys]));

        for i in 1..=2 {
            st.add_form.reset_and_open();
            st.add_form.name = format!("Custom {}", i);
            st.add_form.remote_cidr = format!("192.0.2.{}", i);
            assert!(st.submit_add_form());
        }
        assert_eq!(st.summary_all().managed, 2);

        st.pending_delete_all = true;
        st.confirm_delete_all_managed();
        assert_eq!(st.summary_all().managed, 0);
        assert_eq!(st.manager.all_rules().len(), 1);
    }

    #[test]
    fn compare_state_loads_diffs_swaps_filters_and_exports() {
        let r1 = dummy_rule(1, "PERMIT", "Shared Rule", "ALE Connect v4");
        let r2 = dummy_rule(2, "BLOCK", "Only In A", "ALE Receive v4");
        let r3 = dummy_rule(3, "BLOCK", "Only In B", "ALE Connect v4");

        let mut cmp = CompareState::default();
        cmp.load_a_live(vec![r1.clone(), r2]);
        assert!(cmp.report.is_none());

        cmp.load_b_live(vec![r1, r3]);
        let rep = cmp.report.as_ref().unwrap();
        assert_eq!(rep.summary.added, 1);
        assert_eq!(rep.summary.removed, 1);
        assert_eq!(rep.summary.unchanged, 1);

        // Default filter is DifferencesOnly -> hides the Unchanged rule.
        assert_eq!(cmp.filtered_entries().len(), 2);

        cmp.status_filter = DiffStatusFilter::All;
        assert_eq!(cmp.filtered_entries().len(), 3);

        cmp.status_filter = DiffStatusFilter::Added;
        assert_eq!(cmp.filtered_entries().len(), 1);
        assert_eq!(cmp.filtered_entries()[0].1.display_name(), "Only In B");

        // Swap A and B -> Added becomes Removed and vice versa!
        cmp.swap();
        cmp.status_filter = DiffStatusFilter::Added;
        assert_eq!(cmp.filtered_entries()[0].1.display_name(), "Only In A");

        // Export Markdown & JSON reports
        let dir = std::env::temp_dir();
        let md_path = dir.join("wfp_gui_compare_test.md");
        let json_path = dir.join("wfp_gui_compare_test.json");
        assert!(cmp.export_markdown(&md_path).is_ok());
        assert!(cmp.export_json(&json_path).is_ok());
        assert!(std::fs::read_to_string(&md_path).unwrap().contains("Only In A"));
        let _ = std::fs::remove_file(md_path);
        let _ = std::fs::remove_file(json_path);
    }

    #[test]
    fn callouts_tab_filters_selects_and_jumps_to_rules() {
        let mut r = dummy_rule(10, "CALLOUT_TERMINATING", "Proxy Filter", "ALE Connect Redirect v4 Layer");
        r.callout = Some("NetForwarder Callout".into());
        r.callout_key = Some("{aaaa1111-2222-3333-4444-555555555555}".into());
        let c1 = CalloutInfo {
            callout_id: 77,
            callout_key: "{aaaa1111-2222-3333-4444-555555555555}".into(),
            name: "NetForwarder Callout".into(),
            description: "Redirect to Proxy".into(),
            applicable_layer: "ALE Connect Redirect v4 Layer".into(),
            applicable_layer_key: "{11111111-1111-1111-1111-111111111111}".into(),
            provider: Some("NetForwarder network provider".into()),
            provider_key: None,
            flags: vec!["REGISTERED".into()],
        };
        let c2 = CalloutInfo {
            callout_id: 78,
            callout_key: "{bbbb1111-2222-3333-4444-555555555555}".into(),
            name: "Defender Callout".into(),
            description: "".into(),
            applicable_layer: "ALE Receive/Accept v4 Layer".into(),
            applicable_layer_key: "{22222222-2222-2222-2222-222222222222}".into(),
            provider: Some("Microsoft".into()),
            provider_key: None,
            flags: vec!["REGISTERED".into(), "PERSISTENT".into()],
        };

        let mut st = ViewerState::new(MockWfpBackend::with_rules_and_callouts(vec![r], vec![c1, c2]));
        st.set_tab(ActiveTab::Callouts);
        assert_eq!(st.filtered_callouts().len(), 2);

        st.callout_search = "netforwarder".into();
        assert_eq!(st.filtered_callouts().len(), 1);
        assert_eq!(st.filtered_callouts()[0].callout_id, 77);

        let key = st.filtered_callouts()[0].callout_key.clone();
        st.selected_callout_key = Some(key.clone());
        assert_eq!(st.selected_callout().unwrap().name, "NetForwarder Callout");
        assert_eq!(st.manager.rules_referencing_callout(&key).len(), 1);

        st.jump_to_rules_for_callout(&key);
        assert_eq!(st.tab, ActiveTab::AllRules);
        assert_eq!(st.filtered_rules().len(), 1);
        assert_eq!(st.filtered_rules()[0].filter_id, 10);
    }

    #[test]
    fn compare_state_loads_csv_files() {
        let dir = std::env::temp_dir();
        let path_a = dir.join("wfp_gui_cmp_a.csv");
        let path_b = dir.join("wfp_gui_cmp_b.csv");
        std::fs::write(
            &path_a,
            "filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions\n1,{00000000-0000-0000-0000-000000000001},PERMIT,Base,,L1,S1,P1,false,1,,\n",
        )
        .unwrap();
        std::fs::write(
            &path_b,
            "filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions\n1,{00000000-0000-0000-0000-000000000001},PERMIT,Base,,L1,S1,P1,false,1,,\n2,{00000000-0000-0000-0000-000000000002},CALLOUT_TERMINATING,Proxy Filter,,L2,S2,P2,false,EMPTY,,\n",
        )
        .unwrap();

        let mut cmp = CompareState::default();
        assert!(cmp.load_a_file(&path_a).is_ok());
        assert!(cmp.load_b_file(&path_b).is_ok());
        let rep = cmp.report.as_ref().unwrap();
        assert_eq!(rep.summary.unchanged, 1);
        assert_eq!(rep.summary.added, 1);

        let _ = std::fs::remove_file(path_a);
        let _ = std::fs::remove_file(path_b);
    }

    #[test]
    fn layers_and_sublayers_tab_filters_selects_and_jumps() {
        let r = dummy_rule(
            42,
            "BLOCK",
            "Test Rule",
            "ALE Connect v4 Layer",
        );
        let backend = MockWfpBackend::with_rules(vec![r]);
        *backend.layers.lock().unwrap() = vec![
            LayerInfo {
                layer_id: 48,
                layer_key: "{c38d57d1-05a7-4c33-904f-7fbceee60e83}".into(),
                name: "ALE Connect v4 Layer".into(),
                description: "Outbound connect".into(),
                flags: vec!["BUILTIN".into(), "KERNEL".into()],
                field_count: 18,
            },
            LayerInfo {
                layer_id: 44,
                layer_key: "{e1cd9fe7-f4b5-4273-96c0-592e487b8650}".into(),
                name: "ALE Receive/Accept v4 Layer".into(),
                description: "Inbound accept".into(),
                flags: vec!["BUILTIN".into()],
                field_count: 16,
            },
        ];
        *backend.sublayers.lock().unwrap() = vec![
            SubLayerInfo {
                sublayer_key: "{22222222-2222-2222-2222-222222222222}".into(),
                name: "MPSSVC".into(),
                description: "Windows Firewall".into(),
                provider: Some("Microsoft Corporation".into()),
                provider_key: None,
                weight: 65500,
                flags: vec!["PERSISTENT".into()],
            },
            SubLayerInfo {
                sublayer_key: "{99999999-9999-9999-9999-999999999999}".into(),
                name: "Custom Low".into(),
                description: "".into(),
                provider: None,
                provider_key: None,
                weight: 100,
                flags: vec![],
            },
        ];

        let mut st = ViewerState::new(backend);
        st.set_tab(ActiveTab::Layers);
        assert_eq!(st.filtered_sublayers().len(), 2);
        assert_eq!(st.filtered_layers().len(), 2);

        st.layer_search = "mpssvc".into();
        assert_eq!(st.filtered_sublayers().len(), 1);
        assert_eq!(st.filtered_sublayers()[0].weight, 65500);
        assert_eq!(
            st.manager
                .rule_count_for_sublayer_key("{22222222-2222-2222-2222-222222222222}"),
            1
        );

        st.jump_to_rules_for_sublayer("MPSSVC");
        assert_eq!(st.tab, ActiveTab::AllRules);
        assert_eq!(st.filtered_rules().len(), 1);

        st.set_tab(ActiveTab::Layers);
        st.layer_view_mode = LayerViewMode::Layers;
        st.layer_search = "Connect v4".into();
        assert_eq!(st.filtered_layers().len(), 1);
        st.jump_to_rules_for_layer("ALE Connect v4 Layer");
        assert_eq!(st.tab, ActiveTab::AllRules);
        assert_eq!(st.filtered_rules().len(), 1);
    }

    #[test]
    fn loads_acl_bundle_on_demand_for_rule_and_sublayer() {
        let mut r = dummy_rule(7, "CALLOUT_TERMINATING", "Proxy Filter", "Outbound Transport v4 Layer");
        r.provider_key = Some("{33333333-3333-3333-3333-333333333333}".into());
        let key = r.filter_key.clone();
        let sub_key = r.sublayer_key.clone();
        let mut st = ViewerState::new(MockWfpBackend::with_rules(vec![r]));

        st.selected_filter_key = Some(key.clone());
        assert!(st.current_rule_acl(&key).is_none());

        st.load_acl_for_selected_rule();
        let bundle = st.current_rule_acl(&key).expect("ACL bundle phải được tải");
        let f_acl = bundle.filter_acl.as_ref().unwrap();
        assert_eq!(f_acl.admin_can_modify, Some(false));
        let s_acl = bundle.sublayer_acl.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(s_acl.admin_can_modify, Some(true));
        assert!(bundle.provider_acl.is_some());

        st.selected_sublayer_key = Some(sub_key.clone());
        st.load_acl_for_selected_sublayer();
        let sub_res = st.current_sublayer_acl(&sub_key).unwrap().as_ref().unwrap();
        assert_eq!(sub_res.admin_can_modify, Some(true));
    }

    #[test]
    fn add_rule_form_supports_custom_sublayer_selection_and_acl_hint() {
        let custom_key = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
        let backend = MockWfpBackend::default();
        backend.sublayers.lock().unwrap().push(SubLayerInfo {
            sublayer_key: custom_key.into(),
            name: "Custom Target Sublayer".into(),
            description: String::new(),
            provider: Some("Test".into()),
            provider_key: None,
            weight: 0x4000,
            flags: vec![],
        });
        let mut st = ViewerState::new(backend);

        // Default form leaves sublayer_key as None.
        st.add_form.reset_and_open();
        assert!(st.add_form.to_spec().unwrap().sublayer_key.is_none());

        // Pre-filled from SubLayers panel.
        st.add_form.reset_and_open_with_sublayer(custom_key);
        st.add_form.name = "Rule in custom sublayer".into();
        st.add_form.remote_cidr = "192.0.2.10".into();
        assert_eq!(
            st.add_form.to_spec().unwrap().sublayer_key.as_deref(),
            Some(custom_key)
        );
        assert!(st.submit_add_form());
        let added = st.manager.all_rules().first().unwrap();
        assert_eq!(added.sublayer_key, custom_key);
        assert_eq!(added.sublayer, "Custom Target Sublayer");
        assert!(added.is_managed());

        // Access denied on custom sublayer appends an ACL hint.
        let mut denied_backend = MockWfpBackend::default();
        denied_backend.add_error = Some(wfp_core::WfpError::win32("FwpmFilterAdd0", 5));
        let mut st_denied = ViewerState::new(denied_backend);
        st_denied.add_form.reset_and_open_with_sublayer(custom_key);
        st_denied.add_form.name = "Denied Rule".into();
        st_denied.add_form.remote_cidr = "192.0.2.11".into();
        assert!(!st_denied.submit_add_form());
        let err_msg = st_denied.add_form.validation_error.as_deref().unwrap();
        assert!(err_msg.contains("ACL"));
    }

    #[test]
    fn exports_json_and_csv_filtered_by_sublayer() {
        let mut r1 = dummy_rule(1, "PERMIT", "Rule In Sub A", "ALE Connect v4");
        r1.sublayer = "SubLayer Alpha".into();
        r1.sublayer_key = "{aaaa0000-0000-0000-0000-000000000001}".into();
        let mut r2 = dummy_rule(2, "BLOCK", "Rule In Sub B", "ALE Connect v4");
        r2.sublayer = "SubLayer Beta".into();
        r2.sublayer_key = "{bbbb0000-0000-0000-0000-000000000002}".into();

        let mut st = ViewerState::new(MockWfpBackend::with_rules(vec![r1, r2]));
        assert_eq!(
            st.manager.distinct_sublayers(),
            vec!["SubLayer Alpha", "SubLayer Beta"]
        );

        // Filter via FilterQuery.sublayer
        st.query.sublayer = Some("SubLayer Alpha".into());
        assert_eq!(st.filtered_rules().len(), 1);
        assert_eq!(st.filtered_rules()[0].name, "Rule In Sub A");

        // Direct export by sublayer_key
        let dir = std::env::temp_dir();
        let json_path = dir.join("wfp_sublayer_export_test.json");
        let csv_path = dir.join("wfp_sublayer_export_test.csv");

        st.export_sublayer_json(
            "{bbbb0000-0000-0000-0000-000000000002}",
            "SubLayer Beta",
            &json_path,
        );
        let json = std::fs::read_to_string(&json_path).unwrap();
        assert!(json.contains("Rule In Sub B"));
        assert!(!json.contains("Rule In Sub A"));

        st.export_sublayer_csv(
            "{aaaa0000-0000-0000-0000-000000000001}",
            "SubLayer Alpha",
            &csv_path,
        );
        let csv = std::fs::read_to_string(&csv_path).unwrap();
        assert!(csv.contains("Rule In Sub A"));
        assert!(!csv.contains("Rule In Sub B"));

        let _ = std::fs::remove_file(json_path);
        let _ = std::fs::remove_file(csv_path);
    }
}
