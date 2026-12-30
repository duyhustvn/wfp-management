use wfp_core::{
    FilterQuery, IpVersion, LayerKind, MockWfpBackend, NewRuleSpec, PortFilter, ProtocolFilter,
    RuleAction, RuleDirection, WfpError, WfpManager, WfpRule, Win32WfpBackend,
};

fn system_rule(id: u64) -> WfpRule {
    WfpRule {
        filter_id: id,
        filter_key: format!("{{11111111-1111-1111-1111-{:012}}}", id),
        name: format!("Windows Builtin Rule {}", id),
        description: "Protected system rule".into(),
        action: "PERMIT".into(),
        callout: None,
        callout_key: None,
        layer: "ALE Connect v4 Layer".into(),
        layer_key: "{c38d57d1-05a7-4c33-904f-7fbceee60e83}".into(),
        sublayer: "WFP Built-in MPSSVC Windows Firewall Sublayer".into(),
        sublayer_key: "{b3cdd441-af90-41ba-a745-7c6008ff2300}".into(),
        provider: Some("Microsoft Corporation".into()),
        provider_key: Some("{1bebc969-61a5-4732-a177-847a0817862a}".into()),
        weight: "10".into(),
        effective_weight: "10".into(),
        flags: vec!["PERSISTENT".into()],
        conditions: vec![],
    }
}

#[test]
fn stage2_mock_end_to_end_dynamic_and_persistent_lifecycle() {
    // 1. Dynamic session: allows non-persistent rules, blocks persistent flag.
    let mut dyn_mgr = WfpManager::new(MockWfpBackend::with_mode(vec![system_rule(1)], true));
    dyn_mgr.refresh().unwrap();

    let persistent_spec = NewRuleSpec {
        name: "Should Fail In Dynamic".into(),
        remote_cidr: Some("192.0.2.55".into()),
        persistent: true,
        ..Default::default()
    };
    assert!(matches!(
        dyn_mgr.add_rule(&persistent_spec),
        Err(WfpError::Validation(_))
    ));

    let dyn_spec = NewRuleSpec {
        name: "Block Notepad Outbound 443".into(),
        description: "Integration test".into(),
        action: RuleAction::Block,
        layer_kind: LayerKind::AleAuth,
        direction: RuleDirection::Outbound,
        ip_version: IpVersion::Ipv4,
        protocol: ProtocolFilter::Tcp,
        app_path: Some(r"C:\Windows\System32\notepad.exe".into()),
        remote_cidr: Some("192.0.2.0/24".into()),
        remote_port: PortFilter::Single(443),
        local_port: PortFilter::Range {
            start: 49152,
            end: 65535,
        },
        weight: 12,
        persistent: false,
        sublayer_key: None,
    };

    let created = dyn_mgr.add_rule(&dyn_spec).unwrap();
    assert_eq!(dyn_mgr.summary().managed, 1);

    let managed = dyn_mgr.query(&FilterQuery {
        managed_only: true,
        ..Default::default()
    });
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].conditions.len(), 5);
    assert!(managed[0].flags.is_empty());

    // System rule must remain un-deletable.
    assert!(matches!(
        dyn_mgr.delete_managed_rule(&system_rule(1).filter_key),
        Err(WfpError::ProtectedRule(_))
    ));

    // Delete managed rule cleanly.
    dyn_mgr.delete_managed_rule(&created.filter_key).unwrap();
    assert_eq!(dyn_mgr.summary().managed, 0);
    assert_eq!(dyn_mgr.all_rules().len(), 1);

    // 2. Standard (non-dynamic) session: allows persistent IPv6 rules.
    let mut std_mgr = WfpManager::new(MockWfpBackend::with_mode(vec![system_rule(2)], false));
    std_mgr.refresh().unwrap();

    let v6_spec = NewRuleSpec {
        name: "Permit IPv6 Docs Subnet".into(),
        action: RuleAction::Permit,
        direction: RuleDirection::Inbound,
        ip_version: IpVersion::Ipv6,
        protocol: ProtocolFilter::Udp,
        remote_cidr: Some("2001:db8::/32".into()),
        remote_port: PortFilter::Single(53),
        persistent: true,
        ..Default::default()
    };

    let created_v6 = std_mgr.add_rule(&v6_spec).unwrap();
    let v6_rule = std_mgr
        .all_rules()
        .iter()
        .find(|r| r.filter_key == created_v6.filter_key)
        .unwrap();
    assert!(v6_rule.is_managed());
    assert!(v6_rule.flags.iter().any(|f| f == "PERSISTENT"));
    assert_eq!(v6_rule.layer, "ALE Receive/Accept v6 Layer");

    assert_eq!(std_mgr.delete_all_managed_rules().unwrap(), 1);
    assert_eq!(std_mgr.all_rules().len(), 1);
}

#[test]
fn stage2_live_dynamic_session_add_list_guard_delete() {
    // Opens a DYNAMIC WFP session so even if the process terminates early,
    // Windows BFE automatically removes the temporary test rule/sublayer/provider!
    let backend = match Win32WfpBackend::open(true) {
        Ok(b) => b,
        Err(err) if err.is_access_denied() => {
            eprintln!(
                "[SKIP] stage2_live_dynamic_session_add_list_guard_delete: cần quyền Administrator ({})",
                err
            );
            return;
        }
        Err(err) => panic!("Không thể mở Dynamic WFP session: {}", err),
    };

    let mut mgr = WfpManager::new(backend);
    match mgr.refresh() {
        Ok(_) => {}
        Err(err) if err.is_access_denied() => {
            eprintln!(
                "[SKIP] stage2_live_dynamic_session_add_list_guard_delete: cần quyền Administrator ({})",
                err
            );
            return;
        }
        Err(err) => panic!("refresh thất bại: {}", err),
    }

    // Verify system-rule safety guard against a real Microsoft/system rule on this PC.
    let real_system_rule = mgr
        .all_rules()
        .iter()
        .find(|r| !r.is_managed())
        .expect("Máy Windows phải có ít nhất 1 system rule")
        .filter_key
        .clone();
    assert!(
        matches!(
            mgr.delete_managed_rule(&real_system_rule),
            Err(WfpError::ProtectedRule(_))
        ),
        "Guard phải chặn xóa rule hệ thống thật"
    );

    // Add a completely harmless test rule targeting RFC 5737 TEST-NET-1 (192.0.2.254:65432)
    // and notepad.exe, inside our Dynamic session.
    let spec = NewRuleSpec {
        name: "WFP Manager Live Integration Test Rule".into(),
        description: "Temporary dynamic rule - auto-deleted by test and BFE".into(),
        action: RuleAction::Block,
        layer_kind: LayerKind::AleAuth,
        direction: RuleDirection::Outbound,
        ip_version: IpVersion::Ipv4,
        protocol: ProtocolFilter::Tcp,
        app_path: Some(r"C:\Windows\System32\notepad.exe".into()),
        remote_cidr: Some("192.0.2.254/32".into()),
        remote_port: PortFilter::Single(65432),
        local_port: PortFilter::Any,
        weight: 8,
        persistent: false,
        sublayer_key: None,
    };

    let created = mgr
        .add_rule(&spec)
        .expect("Thêm filter trên Dynamic WFP session phải thành công");

    // Confirm the rule appears in live BFE enumeration and is recognized as managed.
    let found = mgr
        .all_rules()
        .iter()
        .find(|r| r.filter_key.eq_ignore_ascii_case(&created.filter_key))
        .expect("Rule vừa tạo phải xuất hiện trong FwpmFilterEnum0");
    assert!(found.is_managed());
    assert_eq!(found.action, "BLOCK");
    assert_eq!(found.name, "WFP Manager Live Integration Test Rule");
    assert!(
        found
            .conditions
            .iter()
            .any(|c| c.field == "ALE_APP_ID" && c.value.to_lowercase().ends_with("notepad.exe")),
        "Điều kiện ALE_APP_ID phải giải mã được notepad.exe: {:?}",
        found.conditions
    );
    assert!(
        found
            .conditions
            .iter()
            .any(|c| c.field == "IP_REMOTE_ADDRESS" && c.value == "192.0.2.254/32"),
        "Điều kiện IP_REMOTE_ADDRESS phải khớp 192.0.2.254/32: {:?}",
        found.conditions
    );
    assert!(
        found
            .conditions
            .iter()
            .any(|c| c.field == "IP_REMOTE_PORT" && c.value == "65432"),
        "Điều kiện IP_REMOTE_PORT phải khớp 65432: {:?}",
        found.conditions
    );

    // Delete the rule via our safe API and verify it is gone.
    mgr.delete_managed_rule(&created.filter_key)
        .expect("Xóa rule của chính mình phải thành công");

    assert!(
        !mgr.all_rules()
            .iter()
            .any(|r| r.filter_key.eq_ignore_ascii_case(&created.filter_key)),
        "Rule đã xóa không được còn tồn tại trong BFE"
    );
}
