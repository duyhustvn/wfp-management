use wfp_core::{
    ActionFilter, FilterQuery, MockWfpBackend, NtPathMapper, SortColumn, SortOrder, WfpBackend,
    WfpCondition, WfpError, WfpManager, WfpRule, Win32WfpBackend,
};

fn build_fixture_rules() -> Vec<WfpRule> {
    vec![
        WfpRule {
            filter_id: 66210,
            filter_key: "{dc95b53e-01cf-4058-821d-350b3d0d4676}".into(),
            name: "Boot Time Filter".into(),
            description: "Before service starts".into(),
            action: "PERMIT".into(),
            callout: None,
            callout_key: None,
            layer: "ALE Receive/Accept v6 Layer".into(),
            layer_key: "{c38d57d1-05a7-4c33-904f-7fbceee60e82}".into(),
            sublayer: "WFP Built-in MPSSVC Windows Firewall Sublayer".into(),
            sublayer_key: "{b3cdd441-af90-41ba-a745-7c6008ff2300}".into(),
            provider: Some("Microsoft Corporation".into()),
            provider_key: Some("{1bebc969-61a5-4732-a177-847a0817862a}".into()),
            weight: "1".into(),
            effective_weight: "1153414085816090624".into(),
            flags: vec!["BOOTTIME".into(), "INDEXED".into()],
            conditions: vec![
                WfpCondition {
                    field: "IP_PROTOCOL".into(),
                    match_type: "==".into(),
                    value: "58 (ICMPv6)".into(),
                    raw_value: None,
                },
                WfpCondition {
                    field: "IP_LOCAL_PORT".into(),
                    match_type: "==".into(),
                    value: "135".into(),
                    raw_value: None,
                },
            ],
        },
        WfpRule {
            filter_id: 68847,
            filter_key: "{4f2db1c9-58a7-46ee-b04c-c1d6f5d2efd1}".into(),
            name: "windefend_auth_recv_accept_v4".into(),
            description: "windefend".into(),
            action: "CALLOUT_INSPECTION".into(),
            callout: Some("windefend_auth_recv_accept_v4".into()),
            callout_key: Some("{88888888-58a7-46ee-b04c-c1d6f5d2efd1}".into()),
            layer: "ALE Receive/Accept v4 Layer".into(),
            layer_key: "{e1cd9fe7-f4b5-4273-96c0-592e487b8650}".into(),
            sublayer: "windefend".into(),
            sublayer_key: "{99999999-58a7-46ee-b04c-c1d6f5d2efd1}".into(),
            provider: None,
            provider_key: None,
            weight: "EMPTY".into(),
            effective_weight: "1688849860263936".into(),
            flags: vec![],
            conditions: vec![WfpCondition {
                field: "IP_PROTOCOL".into(),
                match_type: "==".into(),
                value: "17 (UDP)".into(),
                raw_value: None,
            }],
        },
        WfpRule {
            filter_id: 68881,
            filter_key: "{9ce21f54-6b27-441d-9a56-ac9d2a890ca1}".into(),
            name: "language_server.exe".into(),
            description: "language_server.exe".into(),
            action: "BLOCK".into(),
            callout: None,
            callout_key: None,
            layer: "ALE Connect v4 Layer".into(),
            layer_key: "{c38d57d1-05a7-4c33-904f-7fbceee60e83}".into(),
            sublayer: "WFP Built-in MPSSVC Windows Firewall Sublayer".into(),
            sublayer_key: "{b3cdd441-af90-41ba-a745-7c6008ff2300}".into(),
            provider: Some("Microsoft Corporation".into()),
            provider_key: Some("{1bebc969-61a5-4732-a177-847a0817862a}".into()),
            weight: "9".into(),
            effective_weight: "10377982941077700608".into(),
            flags: vec!["INDEXED".into()],
            conditions: vec![
                WfpCondition {
                    field: "ALE_APP_ID".into(),
                    match_type: "==".into(),
                    value: r"C:\Users\duyle\app\language_server.exe".into(),
                    raw_value: Some(
                        r"\device\harddiskvolume3\users\duyle\app\language_server.exe".into(),
                    ),
                },
                WfpCondition {
                    field: "IP_PROTOCOL".into(),
                    match_type: "==".into(),
                    value: "6 (TCP)".into(),
                    raw_value: None,
                },
            ],
        },
    ]
}

#[test]
fn stage1_full_query_sort_summary_and_export_pipeline() {
    let mut mgr = WfpManager::new(MockWfpBackend::with_rules(build_fixture_rules()));
    assert_eq!(mgr.refresh().unwrap().len(), 3);

    // Search by resolved DOS path and by raw NT path both work.
    let by_dos = mgr.query(&FilterQuery {
        search: r"C:\Users\duyle".into(),
        ..Default::default()
    });
    assert_eq!(by_dos.len(), 1);
    assert_eq!(by_dos[0].filter_id, 68881);
    assert_eq!(
        by_dos[0].app_path(),
        Some(r"C:\Users\duyle\app\language_server.exe")
    );

    let by_nt = mgr.query(&FilterQuery {
        search: "harddiskvolume3".into(),
        ..Default::default()
    });
    assert_eq!(by_nt.len(), 1);

    // Search by callout name works.
    let by_callout = mgr.query(&FilterQuery {
        search: "windefend_auth".into(),
        action: ActionFilter::Callout,
        ..Default::default()
    });
    assert_eq!(by_callout.len(), 1);
    assert_eq!(by_callout[0].filter_id, 68847);

    // Sort across all columns.
    for col in [
        SortColumn::FilterId,
        SortColumn::Action,
        SortColumn::Name,
        SortColumn::Layer,
        SortColumn::Provider,
        SortColumn::ConditionCount,
    ] {
        let asc = mgr.query(&FilterQuery {
            sort_by: col,
            sort_order: SortOrder::Asc,
            ..Default::default()
        });
        let desc = mgr.query(&FilterQuery {
            sort_by: col,
            sort_order: SortOrder::Desc,
            ..Default::default()
        });
        assert_eq!(asc.len(), 3);
        assert_eq!(desc.len(), 3);
        assert_eq!(asc[0].filter_id, desc[2].filter_id);
    }

    // Export JSON and CSV to temp files.
    let dir = std::env::temp_dir();
    let json_path = dir.join("wfp_stage1_int_test.json");
    let csv_path = dir.join("wfp_stage1_int_test.csv");

    let q_block = FilterQuery {
        action: ActionFilter::Block,
        ..Default::default()
    };
    assert_eq!(mgr.export_json_to_file(&q_block, &json_path).unwrap(), 1);
    assert_eq!(mgr.export_csv_to_file(&q_block, &csv_path).unwrap(), 1);

    let json = std::fs::read_to_string(&json_path).unwrap();
    assert!(json.contains("language_server.exe"));
    assert!(!json.contains("Boot Time Filter"));

    let csv = std::fs::read_to_string(&csv_path).unwrap();
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.contains("68881"));

    let _ = std::fs::remove_file(json_path);
    let _ = std::fs::remove_file(csv_path);
}

#[test]
fn stage1_live_system_nt_path_mapper_resolves_c_drive() {
    let mapper = NtPathMapper::from_system();
    if mapper.mappings().is_empty() {
        eprintln!("[SKIP] QueryDosDeviceW bị hạn chế trong sandbox; kiểm tra lại khi chạy ngoài sandbox.");
        return;
    }

    let c_entry = mapper
        .mappings()
        .iter()
        .find(|(_, drive)| drive.eq_ignore_ascii_case("C:"));
    assert!(c_entry.is_some(), "Hệ thống Windows phải có ánh xạ ổ C:");

    let (nt_c, _) = c_entry.unwrap();
    let sample_nt = format!(r"{}\Windows\System32\cmd.exe", nt_c);
    assert_eq!(mapper.nt_to_dos(&sample_nt), r"C:\Windows\System32\cmd.exe");
}

#[test]
fn stage1_live_wfp_read_when_elevated() {
    let backend = match Win32WfpBackend::open(false) {
        Ok(b) => b,
        Err(err) if err.is_access_denied() => {
            eprintln!("[SKIP] stage1_live_wfp_read_when_elevated: cần quyền Administrator ({})", err);
            return;
        }
        Err(err) => panic!("Lỗi không mong muốn khi mở WFP engine: {}", err),
    };

    match backend.list_filters() {
        Ok(rules) => {
            assert!(!rules.is_empty(), "Máy Windows đang chạy phải có WFP rules");
            let callouts = backend.list_callouts().expect("list_callouts phải thành công khi có quyền Admin");
            assert!(!callouts.is_empty(), "Máy Windows đang chạy phải có ít nhất 1 WFP callout");
            let layers = backend.list_layers().expect("list_layers phải thành công khi có quyền Admin");
            assert!(!layers.is_empty(), "Máy Windows đang chạy phải có các WFP layer tích hợp sẵn");
            let sublayers = backend.list_sublayers().expect("list_sublayers phải thành công khi có quyền Admin");
            assert!(!sublayers.is_empty(), "Máy Windows đang chạy phải có các WFP sublayer tích hợp sẵn");
            let mock = MockWfpBackend::with_rules_and_callouts(rules, callouts);
            *mock.layers.lock().unwrap() = layers;
            *mock.sublayers.lock().unwrap() = sublayers;
            let mut mgr = WfpManager::new(mock);
            mgr.refresh().unwrap();
            let summary = mgr.summary();
            assert!(summary.total > 0);
            assert!(summary.permit > 0);
            assert!(!mgr.all_callouts().is_empty());
            assert!(!mgr.all_layers().is_empty());
            assert!(!mgr.all_sublayers().is_empty());
        }
        Err(WfpError::Win32 { .. }) => {
            eprintln!("[SKIP] list_filters cần quyền Administrator để chạy live test");
        }
        Err(err) => panic!("Lỗi bất ngờ: {}", err),
    }
}
