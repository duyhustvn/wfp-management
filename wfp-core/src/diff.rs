use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::WfpError;
use crate::model::{WfpCondition, WfpRule};

fn default_schema_version() -> u32 {
    1
}

/// Serializable snapshot of a set of WFP rules (with metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSnapshot {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub captured_at_unix: u64,
    pub rules: Vec<WfpRule>,
}

impl RuleSnapshot {
    pub fn new(label: impl Into<String>, rules: Vec<WfpRule>) -> Self {
        let captured_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema_version: 1,
            label: label.into(),
            captured_at_unix,
            rules,
        }
    }
}

/// Loads a `RuleSnapshot` from JSON text.
/// Supports BOTH wrapped `RuleSnapshot` objects and plain JSON arrays (`Vec<WfpRule>`)
/// such as files exported by `wfp-list --json` or `WFP Manager`.
pub fn load_snapshot_from_str(
    content: &str,
    fallback_label: &str,
) -> Result<RuleSnapshot, WfpError> {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(WfpError::Validation("File JSON rỗng.".into()));
    }

    if trimmed.starts_with('[') {
        let rules: Vec<WfpRule> = serde_json::from_str(trimmed)
            .map_err(|e| WfpError::Validation(format!("Không đọc được mảng WFP JSON: {}", e)))?;
        Ok(RuleSnapshot {
            schema_version: 1,
            label: fallback_label.to_string(),
            captured_at_unix: 0,
            rules,
        })
    } else {
        let mut snap: RuleSnapshot = serde_json::from_str(trimmed)
            .map_err(|e| WfpError::Validation(format!("Không đọc được file snapshot JSON: {}", e)))?;
        if snap.label.trim().is_empty() {
            snap.label = fallback_label.to_string();
        }
        Ok(snap)
    }
}

pub fn load_snapshot_from_file(path: &Path) -> Result<RuleSnapshot, WfpError> {
    let content = fs::read_to_string(path).map_err(|e| WfpError::Io(e.to_string()))?;
    let fallback_label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let is_csv = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    if is_csv {
        load_snapshot_from_csv_str(&content, fallback_label)
    } else {
        load_snapshot_from_str(&content, fallback_label)
    }
}

/// Loads a `RuleSnapshot` from RFC-4180 CSV text exported by `WFP Manager`.
/// Maps columns by header name so both 12-column legacy CSVs and 14-column CSVs
/// (with `callout` / `callout_key`) work seamlessly.
pub fn load_snapshot_from_csv_str(
    content: &str,
    fallback_label: &str,
) -> Result<RuleSnapshot, WfpError> {
    let trimmed = content.trim_start_matches('\u{feff}');
    if trimmed.trim().is_empty() {
        return Err(WfpError::Validation("File CSV rỗng.".into()));
    }

    let records = parse_csv_records(trimmed)?;
    let (header, rows) = records
        .split_first()
        .ok_or_else(|| WfpError::Validation("File CSV không có dòng tiêu đề.".into()))?;

    let mut col_idx: HashMap<String, usize> = HashMap::new();
    for (i, name) in header.iter().enumerate() {
        col_idx.insert(name.trim().to_lowercase(), i);
    }

    if !col_idx.contains_key("filter_key") && !col_idx.contains_key("filter_id") {
        return Err(WfpError::Validation(
            "File CSV không đúng định dạng WFP Manager (thiếu cột 'filter_key' hoặc 'filter_id')."
                .into(),
        ));
    }

    let get_field = |row: &[String], name: &str| -> String {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .cloned()
            .unwrap_or_default()
    };

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let filter_id = get_field(row, "filter_id").trim().parse::<u64>().unwrap_or(0);
        let provider_raw = get_field(row, "provider");
        let callout_raw = get_field(row, "callout");
        let callout_key_raw = get_field(row, "callout_key");
        let flags_raw = get_field(row, "flags");
        let conds_raw = get_field(row, "conditions");

        let flags: Vec<String> = flags_raw
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();

        let conditions = parse_conditions_csv(&conds_raw);

        rules.push(WfpRule {
            filter_id,
            filter_key: get_field(row, "filter_key"),
            name: get_field(row, "name"),
            description: get_field(row, "description"),
            action: get_field(row, "action"),
            callout: (!callout_raw.trim().is_empty()).then_some(callout_raw),
            callout_key: (!callout_key_raw.trim().is_empty()).then_some(callout_key_raw),
            layer: get_field(row, "layer"),
            layer_key: get_field(row, "layer_key"),
            sublayer: get_field(row, "sublayer"),
            sublayer_key: get_field(row, "sublayer_key"),
            provider: (!provider_raw.trim().is_empty()).then_some(provider_raw),
            provider_key: {
                let pk = get_field(row, "provider_key");
                (!pk.trim().is_empty()).then_some(pk)
            },
            weight: get_field(row, "weight"),
            effective_weight: get_field(row, "effective_weight"),
            flags,
            conditions,
        });
    }

    Ok(RuleSnapshot {
        schema_version: 1,
        label: fallback_label.to_string(),
        captured_at_unix: 0,
        rules,
    })
}

fn parse_csv_records(input: &str) -> Result<Vec<Vec<String>>, WfpError> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                }
                _ => field.push(ch),
            }
        }
    }

    if in_quotes {
        return Err(WfpError::Validation(
            "File CSV lỗi cú pháp: dấu ngoặc kép không được đóng.".into(),
        ));
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        records.push(row);
    }

    Ok(records)
}

fn parse_conditions_csv(raw: &str) -> Vec<WfpCondition> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut it = part.splitn(3, ' ');
            let field = it.next().unwrap_or("").trim().to_string();
            let match_type = it.next().unwrap_or("").trim().to_string();
            let value = it.next().unwrap_or("").trim().to_string();
            WfpCondition {
                field,
                match_type,
                value,
                raw_value: None,
            }
        })
        .collect()
}

pub fn save_snapshot_to_file(snapshot: &RuleSnapshot, path: &Path) -> Result<(), WfpError> {
    let text = serde_json::to_string_pretty(snapshot)
        .map_err(|e| WfpError::Io(format!("Lỗi serialize snapshot: {}", e)))?;
    fs::write(path, text).map_err(|e| WfpError::Io(e.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DiffMode {
    /// Pass 1 matches by `filter_key` (GUID); Pass 2 matches remaining rules by semantic signature
    /// so dynamic rules (across reboots or across two different PCs) don't falsely appear as Added+Removed.
    #[default]
    Smart,
    /// Only matches rules that share the exact same `filter_key` (GUID).
    StrictByKey,
}

impl DiffMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Smart => "Thông minh (Key + Nội dung)",
            Self::StrictByKey => "Nghiêm ngặt (Chỉ theo Filter Key)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOptions {
    pub mode: DiffMode,
    pub ignore_filter_id: bool,
    pub ignore_effective_weight: bool,
    pub ignore_condition_order: bool,
    pub ignore_flag_order: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            mode: DiffMode::Smart,
            ignore_filter_id: true,
            ignore_effective_weight: true,
            ignore_condition_order: true,
            ignore_flag_order: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiffStatus {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl DiffStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Added => "Thêm mới",
            Self::Removed => "Bị xóa",
            Self::Modified => "Thay đổi",
            Self::Unchanged => "Giống nhau",
        }
    }

    pub fn symbol(&self) -> &'static str {
        match self {
            Self::Added => "+",
            Self::Removed => "-",
            Self::Modified => "~",
            Self::Unchanged => "=",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchedBy {
    None,
    FilterKey,
    Semantic,
}

impl MatchedBy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "-",
            Self::FilterKey => "Filter Key (GUID)",
            Self::Semantic => "Nội dung (Semantic)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionDiff {
    pub only_in_a: Vec<WfpCondition>,
    pub only_in_b: Vec<WfpCondition>,
    pub common: Vec<WfpCondition>,
}

impl ConditionDiff {
    pub fn has_differences(&self) -> bool {
        !self.only_in_a.is_empty() || !self.only_in_b.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDiffEntry {
    pub status: DiffStatus,
    pub matched_by: MatchedBy,
    pub rule_a: Option<WfpRule>,
    pub rule_b: Option<WfpRule>,
    pub field_changes: Vec<FieldChange>,
    pub condition_diff: Option<ConditionDiff>,
}

impl RuleDiffEntry {
    pub fn primary_rule(&self) -> &WfpRule {
        self.rule_b
            .as_ref()
            .or(self.rule_a.as_ref())
            .expect("RuleDiffEntry always has at least rule_a or rule_b")
    }

    pub fn display_name(&self) -> &str {
        self.primary_rule().display_name()
    }

    pub fn layer(&self) -> &str {
        &self.primary_rule().layer
    }

    pub fn provider(&self) -> &str {
        self.primary_rule().provider.as_deref().unwrap_or("-")
    }

    pub fn action_summary(&self) -> String {
        match (&self.rule_a, &self.rule_b) {
            (Some(a), Some(b)) if a.action != b.action => format!("{} → {}", a.action, b.action),
            (Some(a), None) => a.action.clone(),
            (_, Some(b)) => b.action.clone(),
            (None, None) => String::new(),
        }
    }

    pub fn matches_search(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        let check_rule = |r: &WfpRule| {
            r.name.to_lowercase().contains(&q)
                || r.description.to_lowercase().contains(&q)
                || r.layer.to_lowercase().contains(&q)
                || r.sublayer.to_lowercase().contains(&q)
                || r.action.to_lowercase().contains(&q)
                || r.filter_key.to_lowercase().contains(&q)
                || r.filter_id.to_string().contains(&q)
                || r.provider
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&q)
                || r.conditions
                    .iter()
                    .any(|c| c.field.to_lowercase().contains(&q) || c.value.to_lowercase().contains(&q))
        };

        self.rule_a.as_ref().is_some_and(check_rule)
            || self.rule_b.as_ref().is_some_and(check_rule)
            || self.field_changes.iter().any(|fc| {
                fc.field.to_lowercase().contains(&q)
                    || fc.before.to_lowercase().contains(&q)
                    || fc.after.to_lowercase().contains(&q)
            })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub total_a: usize,
    pub total_b: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub label_a: String,
    pub label_b: String,
    pub options: DiffOptions,
    pub summary: DiffSummary,
    pub entries: Vec<RuleDiffEntry>,
}

impl DiffReport {
    pub fn export_json(&self) -> Result<String, WfpError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| WfpError::Io(format!("Lỗi xuất JSON diff: {}", e)))
    }

    pub fn save_json(&self, path: &Path) -> Result<(), WfpError> {
        let json = self.export_json()?;
        fs::write(path, json).map_err(|e| WfpError::Io(e.to_string()))
    }

    pub fn export_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Báo cáo so sánh WFP Rules\n\n");
        out.push_str(&format!("- **Nguồn A (Gốc):** `{}` ({} rules)\n", self.label_a, self.summary.total_a));
        out.push_str(&format!("- **Nguồn B (So sánh):** `{}` ({} rules)\n", self.label_b, self.summary.total_b));
        out.push_str(&format!("- **Chế độ khớp:** {}\n\n", self.options.mode.label()));

        out.push_str("## Tổng quan\n\n");
        out.push_str("| Trạng thái | Số lượng |\n| --- | ---: |\n");
        out.push_str(&format!("| 🟢 Thêm mới (chỉ có ở B) | {} |\n", self.summary.added));
        out.push_str(&format!("| 🔴 Bị xóa (chỉ có ở A) | {} |\n", self.summary.removed));
        out.push_str(&format!("| 🟡 Thay đổi | {} |\n", self.summary.modified));
        out.push_str(&format!("| ⚪ Giống nhau | {} |\n\n", self.summary.unchanged));

        let sections = [
            (DiffStatus::Added, "## 🟢 Rules thêm mới (chỉ có ở B)\n\n"),
            (DiffStatus::Removed, "## 🔴 Rules bị xóa (chỉ có ở A)\n\n"),
            (DiffStatus::Modified, "## 🟡 Rules thay đổi\n\n"),
        ];

        for (status, header) in sections {
            let items: Vec<&RuleDiffEntry> =
                self.entries.iter().filter(|e| e.status == status).collect();
            if items.is_empty() {
                continue;
            }
            out.push_str(header);
            for entry in items {
                let r = entry.primary_rule();
                out.push_str(&format!(
                    "### `[{}]` {} — `{}`\n",
                    entry.status.symbol(),
                    entry.display_name(),
                    entry.action_summary()
                ));
                out.push_str(&format!(
                    "- **Layer:** {} | **SubLayer:** {} | **Provider:** {}\n",
                    r.layer,
                    r.sublayer,
                    r.provider.as_deref().unwrap_or("-")
                ));
                if status == DiffStatus::Modified {
                    out.push_str(&format!("- **Khớp theo:** {}\n", entry.matched_by.label()));
                    for fc in &entry.field_changes {
                        out.push_str(&format!(
                            "  - **{}:** `{}` → `{}`\n",
                            fc.field, fc.before, fc.after
                        ));
                    }
                    if let Some(ref cdiff) = entry.condition_diff {
                        for c in &cdiff.only_in_a {
                            out.push_str(&format!(
                                "  - Condition bị xóa: `- {} {} {}`\n",
                                c.field, c.match_type, c.value
                            ));
                        }
                        for c in &cdiff.only_in_b {
                            out.push_str(&format!(
                                "  - Condition thêm mới: `+ {} {} {}`\n",
                                c.field, c.match_type, c.value
                            ));
                        }
                    }
                } else if !r.conditions.is_empty() {
                    out.push_str("- **Điều kiện:**\n");
                    for c in &r.conditions {
                        out.push_str(&format!("  - `{} {} {}`\n", c.field, c.match_type, c.value));
                    }
                }
                out.push('\n');
            }
        }

        out
    }

    pub fn save_markdown(&self, path: &Path) -> Result<(), WfpError> {
        fs::write(path, self.export_markdown()).map_err(|e| WfpError::Io(e.to_string()))
    }
}

/// Compares two snapshots (`snap_a` as baseline, `snap_b` as target) using `options`.
pub fn diff_snapshots(
    snap_a: &RuleSnapshot,
    snap_b: &RuleSnapshot,
    options: DiffOptions,
) -> DiffReport {
    diff_rules(&snap_a.label, &snap_a.rules, &snap_b.label, &snap_b.rules, options)
}

/// Core 2-pass WFP rule diff engine.
pub fn diff_rules(
    label_a: impl Into<String>,
    rules_a: &[WfpRule],
    label_b: impl Into<String>,
    rules_b: &[WfpRule],
    options: DiffOptions,
) -> DiffReport {
    let mut matched_a = vec![false; rules_a.len()];
    let mut matched_b = vec![false; rules_b.len()];
    let mut entries = Vec::new();

    // Pass 1: Exact match by normalized `filter_key` (GUID).
    let mut b_by_key: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (idx_b, r) in rules_b.iter().enumerate() {
        let key = normalize_key(&r.filter_key);
        if !key.is_empty() {
            b_by_key.entry(key).or_default().push_back(idx_b);
        }
    }

    for (idx_a, ra) in rules_a.iter().enumerate() {
        let key = normalize_key(&ra.filter_key);
        if !key.is_empty() {
            if let Some(queue) = b_by_key.get_mut(&key) {
                if let Some(idx_b) = queue.pop_front() {
                    matched_a[idx_a] = true;
                    matched_b[idx_b] = true;
                    entries.push(compare_pair(ra, &rules_b[idx_b], MatchedBy::FilterKey, options));
                }
            }
        }
    }

    // Pass 2 (Smart mode only): Match remaining rules by Semantic Signature.
    if options.mode == DiffMode::Smart {
        // Pass 2a: Exact semantic signature (including action).
        let mut b_by_exact_sig: HashMap<String, VecDeque<usize>> = HashMap::new();
        for (idx_b, rb) in rules_b.iter().enumerate() {
            if !matched_b[idx_b] {
                let sig = semantic_signature(rb, true);
                b_by_exact_sig.entry(sig).or_default().push_back(idx_b);
            }
        }

        for (idx_a, ra) in rules_a.iter().enumerate() {
            if matched_a[idx_a] {
                continue;
            }
            let sig = semantic_signature(ra, true);
            if let Some(queue) = b_by_exact_sig.get_mut(&sig) {
                if let Some(idx_b) = queue.pop_front() {
                    matched_a[idx_a] = true;
                    matched_b[idx_b] = true;
                    entries.push(compare_pair(ra, &rules_b[idx_b], MatchedBy::Semantic, options));
                }
            }
        }

        // Pass 2b: Same target (layer + sublayer + provider + name + conditions),
        // allowing `action` changes (e.g. PERMIT -> BLOCK) to show up as Modified.
        let mut b_by_target_sig: HashMap<String, VecDeque<usize>> = HashMap::new();
        for (idx_b, rb) in rules_b.iter().enumerate() {
            if !matched_b[idx_b] && (!rb.conditions.is_empty() || !rb.name.trim().is_empty()) {
                let sig = semantic_signature(rb, false);
                b_by_target_sig.entry(sig).or_default().push_back(idx_b);
            }
        }

        for (idx_a, ra) in rules_a.iter().enumerate() {
            if matched_a[idx_a] || (ra.conditions.is_empty() && ra.name.trim().is_empty()) {
                continue;
            }
            let sig = semantic_signature(ra, false);
            if let Some(queue) = b_by_target_sig.get_mut(&sig) {
                if let Some(idx_b) = queue.pop_front() {
                    matched_a[idx_a] = true;
                    matched_b[idx_b] = true;
                    entries.push(compare_pair(ra, &rules_b[idx_b], MatchedBy::Semantic, options));
                }
            }
        }
    }

    // Remaining unmatched rules in A => Removed.
    for (idx_a, ra) in rules_a.iter().enumerate() {
        if !matched_a[idx_a] {
            entries.push(RuleDiffEntry {
                status: DiffStatus::Removed,
                matched_by: MatchedBy::None,
                rule_a: Some(ra.clone()),
                rule_b: None,
                field_changes: Vec::new(),
                condition_diff: None,
            });
        }
    }

    // Remaining unmatched rules in B => Added.
    for (idx_b, rb) in rules_b.iter().enumerate() {
        if !matched_b[idx_b] {
            entries.push(RuleDiffEntry {
                status: DiffStatus::Added,
                matched_by: MatchedBy::None,
                rule_a: None,
                rule_b: Some(rb.clone()),
                field_changes: Vec::new(),
                condition_diff: None,
            });
        }
    }

    entries.sort_by(|x, y| {
        x.status
            .cmp(&y.status)
            .then_with(|| x.layer().cmp(y.layer()))
            .then_with(|| {
                x.display_name()
                    .to_lowercase()
                    .cmp(&y.display_name().to_lowercase())
            })
            .then_with(|| {
                x.primary_rule()
                    .filter_id
                    .cmp(&y.primary_rule().filter_id)
            })
    });

    let mut summary = DiffSummary {
        total_a: rules_a.len(),
        total_b: rules_b.len(),
        ..Default::default()
    };
    for e in &entries {
        match e.status {
            DiffStatus::Added => summary.added += 1,
            DiffStatus::Removed => summary.removed += 1,
            DiffStatus::Modified => summary.modified += 1,
            DiffStatus::Unchanged => summary.unchanged += 1,
        }
    }

    DiffReport {
        label_a: label_a.into(),
        label_b: label_b.into(),
        options,
        summary,
        entries,
    }
}

fn normalize_key(key: &str) -> String {
    let k = key.trim().to_lowercase();
    if k.is_empty() || k == "{00000000-0000-0000-0000-000000000000}" {
        String::new()
    } else {
        k
    }
}

fn condition_canonical_key(c: &WfpCondition) -> String {
    format!(
        "{}|{}|{}",
        c.field.trim().to_lowercase(),
        c.match_type.trim().to_lowercase(),
        c.value.trim().to_lowercase()
    )
}

fn semantic_signature(rule: &WfpRule, include_action: bool) -> String {
    let mut cond_keys: Vec<String> = rule.conditions.iter().map(condition_canonical_key).collect();
    cond_keys.sort();

    let action_part = if include_action {
        rule.action.trim().to_uppercase()
    } else {
        "*".to_string()
    };

    format!(
        "{}|{}|{}|{}|{}|[{}]",
        rule.layer.trim().to_lowercase(),
        rule.sublayer.trim().to_lowercase(),
        rule.provider
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase(),
        rule.name.trim().to_lowercase(),
        action_part,
        cond_keys.join("&&")
    )
}

fn compare_pair(
    a: &WfpRule,
    b: &WfpRule,
    matched_by: MatchedBy,
    options: DiffOptions,
) -> RuleDiffEntry {
    let mut changes = Vec::new();

    if !options.ignore_filter_id && a.filter_id != b.filter_id {
        changes.push(FieldChange {
            field: "filter_id".into(),
            before: a.filter_id.to_string(),
            after: b.filter_id.to_string(),
        });
    }
    if a.name != b.name {
        changes.push(FieldChange {
            field: "name".into(),
            before: a.name.clone(),
            after: b.name.clone(),
        });
    }
    if a.description != b.description {
        changes.push(FieldChange {
            field: "description".into(),
            before: a.description.clone(),
            after: b.description.clone(),
        });
    }
    if a.action != b.action {
        changes.push(FieldChange {
            field: "action".into(),
            before: a.action.clone(),
            after: b.action.clone(),
        });
    }
    if a.callout != b.callout {
        changes.push(FieldChange {
            field: "callout".into(),
            before: a.callout.clone().unwrap_or_else(|| "<không có>".into()),
            after: b.callout.clone().unwrap_or_else(|| "<không có>".into()),
        });
    }
    if (a.callout_key.is_some() || b.callout_key.is_some()) && a.callout_key != b.callout_key {
        changes.push(FieldChange {
            field: "callout_key".into(),
            before: a.callout_key.clone().unwrap_or_else(|| "<không có>".into()),
            after: b.callout_key.clone().unwrap_or_else(|| "<không có>".into()),
        });
    }
    if a.layer != b.layer {
        changes.push(FieldChange {
            field: "layer".into(),
            before: a.layer.clone(),
            after: b.layer.clone(),
        });
    }
    if a.sublayer != b.sublayer {
        changes.push(FieldChange {
            field: "sublayer".into(),
            before: a.sublayer.clone(),
            after: b.sublayer.clone(),
        });
    }
    if a.provider != b.provider {
        changes.push(FieldChange {
            field: "provider".into(),
            before: a.provider.clone().unwrap_or_else(|| "<không có>".into()),
            after: b.provider.clone().unwrap_or_else(|| "<không có>".into()),
        });
    }
    if a.weight != b.weight {
        changes.push(FieldChange {
            field: "weight".into(),
            before: a.weight.clone(),
            after: b.weight.clone(),
        });
    }
    if !options.ignore_effective_weight && a.effective_weight != b.effective_weight {
        changes.push(FieldChange {
            field: "effective_weight".into(),
            before: a.effective_weight.clone(),
            after: b.effective_weight.clone(),
        });
    }

    // Compare flags
    let flags_equal = if options.ignore_flag_order {
        let mut fa = a.flags.clone();
        let mut fb = b.flags.clone();
        fa.sort();
        fb.sort();
        fa == fb
    } else {
        a.flags == b.flags
    };
    if !flags_equal {
        changes.push(FieldChange {
            field: "flags".into(),
            before: if a.flags.is_empty() {
                "<không có>".into()
            } else {
                a.flags.join(", ")
            },
            after: if b.flags.is_empty() {
                "<không có>".into()
            } else {
                b.flags.join(", ")
            },
        });
    }

    // Compare conditions
    let cond_diff = diff_conditions(&a.conditions, &b.conditions, options.ignore_condition_order);
    let conds_changed = if options.ignore_condition_order {
        cond_diff.has_differences()
    } else {
        cond_diff.has_differences()
            || a.conditions
                .iter()
                .map(condition_canonical_key)
                .collect::<Vec<_>>()
                != b.conditions
                    .iter()
                    .map(condition_canonical_key)
                    .collect::<Vec<_>>()
    };

    if conds_changed {
        changes.push(FieldChange {
            field: "conditions".into(),
            before: format!("{} điều kiện", a.conditions.len()),
            after: format!("{} điều kiện", b.conditions.len()),
        });
    }

    let status = if changes.is_empty() {
        DiffStatus::Unchanged
    } else {
        DiffStatus::Modified
    };

    RuleDiffEntry {
        status,
        matched_by,
        rule_a: Some(a.clone()),
        rule_b: Some(b.clone()),
        field_changes: changes,
        condition_diff: Some(cond_diff),
    }
}

fn diff_conditions(
    conds_a: &[WfpCondition],
    conds_b: &[WfpCondition],
    _ignore_order: bool,
) -> ConditionDiff {
    let mut b_counts: BTreeMap<String, VecDeque<&WfpCondition>> = BTreeMap::new();
    for cb in conds_b {
        b_counts
            .entry(condition_canonical_key(cb))
            .or_default()
            .push_back(cb);
    }

    let mut common = Vec::new();
    let mut only_in_a = Vec::new();

    for ca in conds_a {
        let key = condition_canonical_key(ca);
        if let Some(q) = b_counts.get_mut(&key) {
            if q.pop_front().is_some() {
                common.push(ca.clone());
                continue;
            }
        }
        only_in_a.push(ca.clone());
    }

    let mut only_in_b = Vec::new();
    for q in b_counts.into_values() {
        for cb in q {
            only_in_b.push(cb.clone());
        }
    }

    ConditionDiff {
        only_in_a,
        only_in_b,
        common,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rule(id: u64, key: &str, name: &str, action: &str, conds: Vec<(&str, &str, &str)>) -> WfpRule {
        WfpRule {
            filter_id: id,
            filter_key: key.to_string(),
            name: name.to_string(),
            description: format!("Desc {}", name),
            action: action.to_string(),
            callout: None,
            callout_key: None,
            layer: "ALE Connect v4 Layer".to_string(),
            layer_key: "{11111111-1111-1111-1111-111111111111}".to_string(),
            sublayer: "MPSSVC".to_string(),
            sublayer_key: "{22222222-2222-2222-2222-222222222222}".to_string(),
            provider: Some("Microsoft Corporation".to_string()),
            provider_key: None,
            weight: "10".to_string(),
            effective_weight: "1000".to_string(),
            flags: vec!["INDEXED".to_string(), "PERSISTENT".to_string()],
            conditions: conds
                .into_iter()
                .map(|(f, m, v)| WfpCondition {
                    field: f.to_string(),
                    match_type: m.to_string(),
                    value: v.to_string(),
                    raw_value: None,
                })
                .collect(),
        }
    }

    #[test]
    fn identical_rules_with_different_runtime_id_and_reordered_conditions_are_unchanged() {
        let a = mk_rule(
            100,
            "{aaaaaaaa-0000-0000-0000-000000000001}",
            "Allow Chrome",
            "PERMIT",
            vec![
                ("IP_PROTOCOL", "==", "6 (TCP)"),
                ("IP_REMOTE_PORT", "==", "443"),
            ],
        );
        let mut b = mk_rule(
            999, // different runtime filter_id
            "{aaaaaaaa-0000-0000-0000-000000000001}",
            "Allow Chrome",
            "PERMIT",
            vec![
                ("IP_REMOTE_PORT", "==", "443"), // reversed condition order
                ("IP_PROTOCOL", "==", "6 (TCP)"),
            ],
        );
        b.effective_weight = "999999".into();
        b.flags.reverse(); // reversed flag order

        let report = diff_rules("A", &[a], "B", &[b], DiffOptions::default());
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.summary.modified, 0);
        assert_eq!(report.summary.added, 0);
        assert_eq!(report.summary.removed, 0);
        assert_eq!(report.entries[0].matched_by, MatchedBy::FilterKey);
    }

    #[test]
    fn detects_added_removed_and_modified_fields_and_conditions() {
        let r_same = mk_rule(
            1,
            "{11111111-0000-0000-0000-000000000001}",
            "Same",
            "PERMIT",
            vec![("IP_PROTOCOL", "==", "6 (TCP)")],
        );
        let r_removed = mk_rule(
            2,
            "{11111111-0000-0000-0000-000000000002}",
            "Old Rule",
            "BLOCK",
            vec![("IP_REMOTE_PORT", "==", "80")],
        );
        let r_mod_a = mk_rule(
            3,
            "{11111111-0000-0000-0000-000000000003}",
            "App Rule",
            "PERMIT",
            vec![
                ("IP_PROTOCOL", "==", "6 (TCP)"),
                ("IP_REMOTE_PORT", "==", "80"),
            ],
        );
        let mut r_mod_b = mk_rule(
            3,
            "{11111111-0000-0000-0000-000000000003}",
            "App Rule",
            "BLOCK",
            vec![
                ("IP_PROTOCOL", "==", "6 (TCP)"),
                ("IP_REMOTE_PORT", "==", "443"),
            ],
        );
        r_mod_b.weight = "15".into();

        let r_added = mk_rule(
            4,
            "{11111111-0000-0000-0000-000000000004}",
            "New VPN KillSwitch",
            "BLOCK",
            vec![("IP_REMOTE_ADDRESS", "==", "192.0.2.1/32")],
        );

        let report = diff_rules(
            "Before.json",
            &[r_same.clone(), r_removed, r_mod_a],
            "After.json",
            &[r_same, r_mod_b, r_added],
            DiffOptions::default(),
        );

        assert_eq!(report.summary.total_a, 3);
        assert_eq!(report.summary.total_b, 3);
        assert_eq!(report.summary.added, 1);
        assert_eq!(report.summary.removed, 1);
        assert_eq!(report.summary.modified, 1);
        assert_eq!(report.summary.unchanged, 1);

        let mod_entry = report
            .entries
            .iter()
            .find(|e| e.status == DiffStatus::Modified)
            .unwrap();
        assert_eq!(mod_entry.action_summary(), "PERMIT → BLOCK");
        assert!(mod_entry.field_changes.iter().any(|c| c.field == "action"));
        assert!(mod_entry.field_changes.iter().any(|c| c.field == "weight"));
        assert!(mod_entry.field_changes.iter().any(|c| c.field == "conditions"));

        let cdiff = mod_entry.condition_diff.as_ref().unwrap();
        assert_eq!(cdiff.common.len(), 1);
        assert_eq!(cdiff.only_in_a.len(), 1);
        assert_eq!(cdiff.only_in_a[0].value, "80");
        assert_eq!(cdiff.only_in_b.len(), 1);
        assert_eq!(cdiff.only_in_b[0].value, "443");
    }

    #[test]
    fn smart_mode_matches_dynamic_rules_with_different_guids_while_strict_separates_them() {
        let a = mk_rule(
            10,
            "{aaaaaaaa-1111-1111-1111-111111111111}",
            "language_server.exe",
            "PERMIT",
            vec![("ALE_APP_ID", "==", r"C:\app\language_server.exe")],
        );
        let b = mk_rule(
            20,
            "{bbbbbbbb-2222-2222-2222-222222222222}", // regenerated GUID after reboot
            "language_server.exe",
            "PERMIT",
            vec![("ALE_APP_ID", "==", r"C:\app\language_server.exe")],
        );

        let smart = diff_rules("PC1", &[a.clone()], "PC2", &[b.clone()], DiffOptions::default());
        assert_eq!(smart.summary.unchanged, 1);
        assert_eq!(smart.entries[0].matched_by, MatchedBy::Semantic);

        let strict = diff_rules(
            "PC1",
            &[a],
            "PC2",
            &[b],
            DiffOptions {
                mode: DiffMode::StrictByKey,
                ..Default::default()
            },
        );
        assert_eq!(strict.summary.added, 1);
        assert_eq!(strict.summary.removed, 1);
        assert_eq!(strict.summary.unchanged, 0);
    }

    #[test]
    fn smart_mode_pass2b_detects_action_flip_even_when_guid_differs() {
        let a = mk_rule(
            10,
            "{aaaaaaaa-1111-1111-1111-111111111111}",
            "Custom Rule",
            "PERMIT",
            vec![("IP_REMOTE_ADDRESS", "==", "192.0.2.10/32")],
        );
        let b = mk_rule(
            20,
            "{bbbbbbbb-2222-2222-2222-222222222222}",
            "Custom Rule",
            "BLOCK",
            vec![("IP_REMOTE_ADDRESS", "==", "192.0.2.10/32")],
        );

        let report = diff_rules("A", &[a], "B", &[b], DiffOptions::default());
        assert_eq!(report.summary.modified, 1);
        assert_eq!(report.entries[0].matched_by, MatchedBy::Semantic);
        assert_eq!(report.entries[0].action_summary(), "PERMIT → BLOCK");
    }

    #[test]
    fn loads_both_plain_array_and_wrapped_snapshot_json() {
        // Legacy plain array JSON (like `wfp-list --json` output with `"managed"` field)
        let plain_json = r#"[
          {"filter_id":1,"filter_key":"{dc95b53e-01cf-4058-821d-350b3d0d4676}","name":"Rule A","description":"","action":"PERMIT","callout":null,"layer":"ALE Connect v4","sublayer":"MPSSVC","provider":"Microsoft","managed":false,"weight":"1","effective_weight":"1","flags":["INDEXED"],"conditions":[{"field":"IP_PROTOCOL","match_type":"==","value":"6 (TCP)"}]}
        ]"#;
        let snap1 = load_snapshot_from_str(plain_json, "legacy.json").unwrap();
        assert_eq!(snap1.label, "legacy.json");
        assert_eq!(snap1.rules.len(), 1);
        assert_eq!(snap1.rules[0].name, "Rule A");

        // Wrapped RuleSnapshot JSON
        let wrapped = RuleSnapshot::new("Machine A", snap1.rules.clone());
        let wrapped_text = serde_json::to_string_pretty(&wrapped).unwrap();
        let snap2 = load_snapshot_from_str(&wrapped_text, "fallback.json").unwrap();
        assert_eq!(snap2.label, "Machine A");
        assert_eq!(snap2.rules, snap1.rules);

        // Invalid & empty JSON rejected cleanly
        assert!(load_snapshot_from_str("", "x").is_err());
        assert!(load_snapshot_from_str("{not valid json", "x").is_err());
    }

    #[test]
    fn exports_diff_markdown_and_json_cleanly() {
        let a = mk_rule(1, "{11111111-0000-0000-0000-000000000001}", "Old", "PERMIT", vec![]);
        let b = mk_rule(2, "{11111111-0000-0000-0000-000000000002}", "New", "BLOCK", vec![]);
        let report = diff_rules("A.json", &[a], "B.json", &[b], DiffOptions::default());

        let md = report.export_markdown();
        assert!(md.contains("Báo cáo so sánh WFP Rules"));
        assert!(md.contains("A.json"));
        assert!(md.contains("B.json"));
        assert!(md.contains("New"));
        assert!(md.contains("Old"));

        let json = report.export_json().unwrap();
        let roundtrip: DiffReport = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.summary, report.summary);
    }

    #[test]
    fn loads_csv_snapshot_legacy_12_col_and_new_14_col_with_quotes_and_bom() {
        let csv = "\u{feff}filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions\r\n\
68125,{17eb8285-70f8-49b9-b64a-0861ada77d94},CALLOUT_TERMINATING,\"Proxy, \"\"Filter\"\"\",Redirect to Proxy,ALE Connect Redirect v4 Layer,Datagram-Data Proxy Sub-Layer,NetForwarder network provider,false,EMPTY,,\r\n\
68881,{9ce21f54-6b27-441d-9a56-ac9d2a890ca1},BLOCK,app.exe,desc,ALE Connect v4 Layer,MPSSVC,Microsoft Corporation,false,9,INDEXED|PERSISTENT,\"ALE_APP_ID == C:\\Program Files\\My App\\app.exe; IP_PROTOCOL == 6 (TCP)\"\r\n";

        let snap = load_snapshot_from_csv_str(csv, "legacy.csv").unwrap();
        assert_eq!(snap.label, "legacy.csv");
        assert_eq!(snap.rules.len(), 2);

        let r0 = &snap.rules[0];
        assert_eq!(r0.filter_id, 68125);
        assert_eq!(r0.name, "Proxy, \"Filter\"");
        assert_eq!(r0.action, "CALLOUT_TERMINATING");
        assert!(r0.flags.is_empty());
        assert!(r0.conditions.is_empty());
        assert_eq!(r0.callout, None);

        let r1 = &snap.rules[1];
        assert_eq!(r1.flags, vec!["INDEXED", "PERSISTENT"]);
        assert_eq!(r1.conditions.len(), 2);
        assert_eq!(r1.conditions[0].field, "ALE_APP_ID");
        assert_eq!(r1.conditions[0].match_type, "==");
        assert_eq!(
            r1.conditions[0].value,
            r"C:\Program Files\My App\app.exe"
        );
        assert_eq!(r1.conditions[1].value, "6 (TCP)");

        // 14-column CSV with callout and callout_key
        let csv14 = "filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions,callout,callout_key\n\
1,{aaaa0000-0000-0000-0000-000000000001},CALLOUT_TERMINATING,Proxy Filter,Redirect,ALE Connect Redirect v4 Layer,Sub,NetForwarder,false,EMPTY,,,MyCallout,{bbbb0000-0000-0000-0000-000000000002}\n";
        let snap14 = load_snapshot_from_csv_str(csv14, "v2.csv").unwrap();
        assert_eq!(snap14.rules[0].callout.as_deref(), Some("MyCallout"));
        assert_eq!(
            snap14.rules[0].callout_key.as_deref(),
            Some("{bbbb0000-0000-0000-0000-000000000002}")
        );

        // Reject invalid/empty/unclosed quotes
        assert!(load_snapshot_from_csv_str("", "empty.csv").is_err());
        assert!(load_snapshot_from_csv_str("foo,bar\n1,2\n", "bad.csv").is_err());
        assert!(load_snapshot_from_csv_str("filter_id,filter_key\n1,\"unclosed\n", "q.csv").is_err());
    }

    #[test]
    fn loads_csv_file_and_diffs_cross_format_with_json() {
        let dir = std::env::temp_dir();
        let csv_path = dir.join("wfp_diff_csv_test_a.csv");
        let csv_body = "filter_id,filter_key,action,name,description,layer,sublayer,provider,managed,weight,flags,conditions\n\
1,{11111111-0000-0000-0000-000000000001},PERMIT,Keep,desc,ALE Connect v4 Layer,MPSSVC,Microsoft,false,10,INDEXED,IP_PROTOCOL == 6 (TCP)\n";
        std::fs::write(&csv_path, csv_body).unwrap();

        let snap_a = load_snapshot_from_file(&csv_path).unwrap();
        let mut r_keep = mk_rule(
            1,
            "{11111111-0000-0000-0000-000000000001}",
            "Keep",
            "PERMIT",
            vec![("IP_PROTOCOL", "==", "6 (TCP)")],
        );
        r_keep.description = "desc".into();
        r_keep.provider = Some("Microsoft".into());
        r_keep.flags = vec!["INDEXED".into()];
        let r_added = mk_rule(
            2,
            "{22222222-0000-0000-0000-000000000002}",
            "Proxy Filter",
            "CALLOUT_TERMINATING",
            vec![],
        );
        let snap_b = RuleSnapshot::new("after.json", vec![r_keep, r_added]);

        let report = diff_snapshots(&snap_a, &snap_b, DiffOptions::default());
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.summary.added, 1);
        assert_eq!(report.summary.removed, 0);
        assert_eq!(report.summary.modified, 0);

        let _ = std::fs::remove_file(csv_path);
    }
}
