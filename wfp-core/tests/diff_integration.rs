use wfp_core::{
    diff_snapshots, load_snapshot_from_file, save_snapshot_to_file, DiffMode, DiffOptions,
    DiffStatus, FilterQuery, MatchedBy, MockWfpBackend, NewRuleSpec, PortFilter, ProtocolFilter,
    RuleAction, RuleSnapshot, WfpCondition, WfpManager, WfpRule,
};

fn base_system_rule(id: u64, key: &str, name: &str, action: &str) -> WfpRule {
    WfpRule {
        filter_id: id,
        filter_key: key.into(),
        name: name.into(),
        description: "Baseline rule".into(),
        action: action.into(),
        callout: None,
        callout_key: None,
        layer: "ALE Connect v4 Layer".into(),
        layer_key: "{c38d57d1-05a7-4c33-904f-7fbceee60e83}".into(),
        sublayer: "WFP Built-in MPSSVC Windows Firewall Sublayer".into(),
        sublayer_key: "{b3cdd441-af90-41ba-a745-7c6008ff2300}".into(),
        provider: Some("Microsoft Corporation".into()),
        provider_key: Some("{1bebc969-61a5-4732-a177-847a0817862a}".into()),
        weight: "10".into(),
        effective_weight: "100".into(),
        flags: vec!["PERSISTENT".into(), "INDEXED".into()],
        conditions: vec![WfpCondition {
            field: "IP_PROTOCOL".into(),
            match_type: "==".into(),
            value: "6 (TCP)".into(),
            raw_value: None,
        }],
    }
}

#[test]
fn diff_end_to_end_export_modify_reload_and_compare_files() {
    let dir = std::env::temp_dir();
    let snap_a_path = dir.join("wfp_int_diff_before.json");
    let snap_b_path = dir.join("wfp_int_diff_after.json");
    let report_md_path = dir.join("wfp_int_diff_report.md");
    let report_json_path = dir.join("wfp_int_diff_report.json");

    let mut mgr = WfpManager::new(MockWfpBackend::with_rules(vec![
        base_system_rule(
            100,
            "{11111111-1111-1111-1111-000000000001}",
            "Unchanged System Rule",
            "PERMIT",
        ),
        base_system_rule(
            101,
            "{11111111-1111-1111-1111-000000000002}",
            "Modified System Rule",
            "PERMIT",
        ),
    ]));
    mgr.refresh().unwrap();

    // Add a managed rule that will later be deleted before Snapshot B.
    let to_remove = mgr
        .add_rule(&NewRuleSpec {
            name: "Temp Rule To Remove".into(),
            action: RuleAction::Block,
            protocol: ProtocolFilter::Tcp,
            remote_cidr: Some("192.0.2.1/32".into()),
            remote_port: PortFilter::Single(80),
            ..Default::default()
        })
        .unwrap();

    // Export Snapshot A using `export_json_to_file` (plain array format)
    mgr.export_json_to_file(&FilterQuery::default(), &snap_a_path)
        .unwrap();

    // Mutate state: delete old managed rule, add new managed rule, and modify rule #101.
    mgr.delete_managed_rule(&to_remove.filter_key).unwrap();
    mgr.add_rule(&NewRuleSpec {
        name: "Newly Added Rule".into(),
        action: RuleAction::Block,
        protocol: ProtocolFilter::Udp,
        remote_cidr: Some("192.0.2.99/32".into()),
        remote_port: PortFilter::Single(53),
        ..Default::default()
    })
    .unwrap();
    {
        let mut guard = mgr.backend().rules.lock().unwrap();
        let target = guard
            .iter_mut()
            .find(|r| r.filter_key == "{11111111-1111-1111-1111-000000000002}")
            .unwrap();
        target.action = "BLOCK".into();
        target.conditions.push(WfpCondition {
            field: "IP_REMOTE_PORT".into(),
            match_type: "==".into(),
            value: "443".into(),
            raw_value: None,
        });
    }
    mgr.refresh().unwrap();

    // Save Snapshot B using wrapped `RuleSnapshot` format to verify cross-format compatibility!
    let snap_b_obj = RuleSnapshot::new("After Changes", mgr.all_rules().to_vec());
    save_snapshot_to_file(&snap_b_obj, &snap_b_path).unwrap();

    // Load both from disk and compare.
    let loaded_a = load_snapshot_from_file(&snap_a_path).unwrap();
    let loaded_b = load_snapshot_from_file(&snap_b_path).unwrap();
    assert_eq!(loaded_a.rules.len(), 3);
    assert_eq!(loaded_b.rules.len(), 3);

    let report = diff_snapshots(&loaded_a, &loaded_b, DiffOptions::default());
    assert_eq!(report.summary.added, 1);
    assert_eq!(report.summary.removed, 1);
    assert_eq!(report.summary.modified, 1);
    assert_eq!(report.summary.unchanged, 1);

    let added = report
        .entries
        .iter()
        .find(|e| e.status == DiffStatus::Added)
        .unwrap();
    assert_eq!(added.display_name(), "Newly Added Rule");

    let removed = report
        .entries
        .iter()
        .find(|e| e.status == DiffStatus::Removed)
        .unwrap();
    assert_eq!(removed.display_name(), "Temp Rule To Remove");

    let modified = report
        .entries
        .iter()
        .find(|e| e.status == DiffStatus::Modified)
        .unwrap();
    assert_eq!(modified.matched_by, MatchedBy::FilterKey);
    assert_eq!(modified.action_summary(), "PERMIT → BLOCK");
    assert_eq!(modified.condition_diff.as_ref().unwrap().only_in_b.len(), 1);

    // Save diff reports and verify contents.
    report.save_markdown(&report_md_path).unwrap();
    report.save_json(&report_json_path).unwrap();

    let md = std::fs::read_to_string(&report_md_path).unwrap();
    assert!(md.contains("Newly Added Rule"));
    assert!(md.contains("Temp Rule To Remove"));
    assert!(md.contains("PERMIT → BLOCK"));

    let json = std::fs::read_to_string(&report_json_path).unwrap();
    assert!(json.contains("\"added\": 1"));

    let _ = std::fs::remove_file(snap_a_path);
    let _ = std::fs::remove_file(snap_b_path);
    let _ = std::fs::remove_file(report_md_path);
    let _ = std::fs::remove_file(report_json_path);
}

#[test]
fn diff_cross_machine_semantic_vs_strict_key_mode() {
    let pc1 = RuleSnapshot::new(
        "PC-1",
        vec![base_system_rule(
            1,
            "{aaaa0000-0000-0000-0000-000000000001}",
            "Dynamic App Rule",
            "PERMIT",
        )],
    );
    let pc2 = RuleSnapshot::new(
        "PC-2",
        vec![base_system_rule(
            2,
            "{bbbb0000-0000-0000-0000-000000000002}",
            "Dynamic App Rule",
            "PERMIT",
        )],
    );

    let smart = diff_snapshots(&pc1, &pc2, DiffOptions::default());
    assert_eq!(smart.summary.unchanged, 1);
    assert_eq!(smart.entries[0].matched_by, MatchedBy::Semantic);

    let strict = diff_snapshots(
        &pc1,
        &pc2,
        DiffOptions {
            mode: DiffMode::StrictByKey,
            ..Default::default()
        },
    );
    assert_eq!(strict.summary.added, 1);
    assert_eq!(strict.summary.removed, 1);
}

#[test]
fn diff_real_exported_csv_pair_when_present() {
    let p1 = std::path::Path::new(r"C:\Users\duyle\Downloads\wfp_rules_1.csv");
    let p2 = std::path::Path::new(r"C:\Users\duyle\Downloads\wfp_rules_2.csv");
    if !p1.exists() || !p2.exists() {
        eprintln!("[SKIP] Không tìm thấy wfp_rules_1.csv / wfp_rules_2.csv trong Downloads.");
        return;
    }

    let snap1 = load_snapshot_from_file(p1).expect("Phải đọc được wfp_rules_1.csv");
    let snap2 = load_snapshot_from_file(p2).expect("Phải đọc được wfp_rules_2.csv");
    let report = diff_snapshots(&snap1, &snap2, DiffOptions::default());

    assert_eq!(report.summary.total_a, 607);
    assert_eq!(report.summary.total_b, 615);
    assert_eq!(report.summary.unchanged, 607);
    assert_eq!(report.summary.modified, 0);
    assert_eq!(report.summary.removed, 0);
    assert_eq!(report.summary.added, 8);
    assert!(report
        .entries
        .iter()
        .filter(|e| e.status == DiffStatus::Added)
        .all(|e| e.display_name() == "Proxy Filter"));
}
