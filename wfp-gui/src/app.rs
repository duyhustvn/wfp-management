use eframe::egui::{self, Color32, RichText, TextEdit};
use egui_extras::{Column, TableBuilder};
use wfp_core::{
    ActionFilter, CalloutInfo, DiffMode, DiffStatus, IpVersion, LayerInfo, LayerKind,
    ProtocolFilter, RuleAclBundle, RuleAction, RuleDiffEntry, RuleDirection,
    SecurityDescriptorInfo, SortColumn, SortOrder, SubLayerInfo, WfpBackend, WfpRule,
};

use crate::state::{ActiveTab, Banner, DiffStatusFilter, LayerViewMode, ViewerState};

pub struct WfpGuiApp<B: WfpBackend> {
    state: ViewerState<B>,
    reopen_backend: Box<dyn Fn(bool) -> B>,
}

impl<B: WfpBackend> WfpGuiApp<B> {
    pub fn new(backend: B, reopen_backend: Box<dyn Fn(bool) -> B>) -> Self {
        Self {
            state: ViewerState::new(backend),
            reopen_backend,
        }
    }

    fn switch_session_mode(&mut self, dynamic: bool) {
        if self.state.manager.is_dynamic() == dynamic {
            return;
        }
        let new_backend = (self.reopen_backend)(dynamic);
        self.state.manager.replace_backend(new_backend);
        if dynamic {
            self.state.add_form.persistent = false;
        }
        self.state.refresh();
    }

    fn render_top_toolbar(&mut self, ctx: &egui::Context) {
        let summary_all = self.state.summary_all();
        let is_dynamic = self.state.manager.is_dynamic();

        egui::TopBottomPanel::top("top_toolbar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.heading("WFP Manager");
                ui.separator();

                if ui
                    .selectable_label(
                        self.state.tab == ActiveTab::AllRules,
                        format!("Tất cả Rules ({})", summary_all.total),
                    )
                    .clicked()
                {
                    self.state.set_tab(ActiveTab::AllRules);
                }

                if ui
                    .selectable_label(
                        self.state.tab == ActiveTab::ManagedRules,
                        format!("Rules của tôi ({})", summary_all.managed),
                    )
                    .clicked()
                {
                    self.state.set_tab(ActiveTab::ManagedRules);
                }

                if ui
                    .selectable_label(
                        self.state.tab == ActiveTab::Callouts,
                        format!("🔌 Callouts ({})", self.state.manager.all_callouts().len()),
                    )
                    .clicked()
                {
                    self.state.set_tab(ActiveTab::Callouts);
                }

                if ui
                    .selectable_label(
                        self.state.tab == ActiveTab::Layers,
                        format!(
                            "📐 Layers/SubLayers ({}/{})",
                            self.state.manager.all_layers().len(),
                            self.state.manager.all_sublayers().len()
                        ),
                    )
                    .clicked()
                {
                    self.state.set_tab(ActiveTab::Layers);
                }

                if ui
                    .selectable_label(
                        self.state.tab == ActiveTab::CompareRules,
                        "🔍 So sánh Rules",
                    )
                    .clicked()
                {
                    self.state.set_tab(ActiveTab::CompareRules);
                }

                ui.separator();

                if matches!(self.state.tab, ActiveTab::AllRules | ActiveTab::ManagedRules) {
                    if ui
                        .button(RichText::new("➕ Thêm Rule mới").strong())
                        .clicked()
                    {
                        self.state.add_form.reset_and_open();
                    }

                    if ui
                        .add_enabled(
                            summary_all.managed > 0,
                            egui::Button::new("🧹 Xóa tất cả Rule của tôi"),
                        )
                        .clicked()
                    {
                        self.state.pending_delete_all = true;
                    }

                    ui.separator();

                    if ui.button("🔄 Làm mới").clicked() {
                        self.state.refresh();
                    }

                    if ui.button("📄 Xuất JSON").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("wfp_rules.json")
                            .add_filter("JSON", &["json"])
                            .save_file()
                        {
                            self.state.export_json(&path);
                        }
                    }

                    if ui.button("📊 Xuất CSV").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("wfp_rules.csv")
                            .add_filter("CSV", &["csv"])
                            .save_file()
                        {
                            self.state.export_csv(&path);
                        }
                    }

                    ui.toggle_value(&mut self.state.show_summary_drawer, "📈 Thống kê");
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mode_label = if is_dynamic {
                        "Chế độ: Dynamic (An toàn)"
                    } else {
                        "Chế độ: Standard (Persistent)"
                    };
                    let mode_color = if is_dynamic {
                        Color32::from_rgb(90, 200, 130)
                    } else {
                        Color32::from_rgb(240, 180, 70)
                    };

                    if ui
                        .button(RichText::new(mode_label).color(mode_color))
                        .on_hover_text(
                            "Dynamic: Rule tạo ra tự động bị xóa khi đóng app (an toàn khi thử nghiệm).\nStandard: Cho phép tạo rule Persistent tồn tại sau khi khởi động lại máy.\nBấm để chuyển chế độ phiên WFP.",
                        )
                        .clicked()
                    {
                        self.switch_session_mode(!is_dynamic);
                    }
                });
            });

            if let Some(ref banner) = self.state.banner {
                ui.add_space(4.0);
                match banner {
                    Banner::Info(msg) => {
                        ui.label(RichText::new(msg).color(Color32::from_rgb(100, 190, 120)));
                    }
                    Banner::Error(msg) => {
                        ui.label(RichText::new(msg).color(Color32::from_rgb(235, 95, 95)));
                    }
                    Banner::AccessDenied(msg) => {
                        ui.label(
                            RichText::new(msg)
                                .strong()
                                .color(Color32::from_rgb(255, 165, 60)),
                        );
                    }
                }
            }
            ui.add_space(4.0);
        });
    }

    // ========================================================================
    // Tabs 1 & 2: Live Rules Viewer & Managed Rules CRUD
    // ========================================================================

    fn render_filter_bar(&mut self, ctx: &egui::Context) {
        let summary_all = self.state.summary_all();
        let summary_filtered = self.state.summary_filtered();
        let layers = self.state.manager.distinct_layers();
        let sublayers = self.state.manager.distinct_sublayers();
        let providers = self.state.manager.distinct_providers();

        egui::TopBottomPanel::top("filter_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    &format!(
                        "Hiển thị: {} / {}",
                        summary_filtered.total, summary_all.total
                    ),
                    Color32::from_rgb(80, 140, 220),
                );
                badge(
                    ui,
                    &format!("PERMIT: {}", summary_filtered.permit),
                    Color32::from_rgb(60, 165, 90),
                );
                badge(
                    ui,
                    &format!("BLOCK: {}", summary_filtered.block),
                    Color32::from_rgb(210, 70, 70),
                );
                badge(
                    ui,
                    &format!("CALLOUT: {}", summary_filtered.callout),
                    Color32::from_rgb(200, 140, 50),
                );
                badge(
                    ui,
                    &format!("Của tôi: {}", summary_all.managed),
                    Color32::from_rgb(140, 110, 230),
                );
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Tìm kiếm:");
                ui.add(
                    TextEdit::singleline(&mut self.state.query.search)
                        .desired_width(240.0)
                        .hint_text("Tên, App C:\\..., IP, Port, GUID..."),
                );

                egui::ComboBox::from_id_salt("action_filter")
                    .selected_text(self.state.query.action.label())
                    .show_ui(ui, |ui| {
                        for action in [
                            ActionFilter::All,
                            ActionFilter::Permit,
                            ActionFilter::Block,
                            ActionFilter::Callout,
                            ActionFilter::Other,
                        ] {
                            ui.selectable_value(
                                &mut self.state.query.action,
                                action,
                                action.label(),
                            );
                        }
                    });

                let current_layer = self
                    .state
                    .query
                    .layer
                    .as_deref()
                    .unwrap_or("Tất cả Layer");
                egui::ComboBox::from_id_salt("layer_filter")
                    .width(210.0)
                    .selected_text(current_layer)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.state.query.layer, None, "Tất cả Layer");
                        for layer in &layers {
                            ui.selectable_value(
                                &mut self.state.query.layer,
                                Some(layer.clone()),
                                layer,
                            );
                        }
                    });

                let current_sublayer = self
                    .state
                    .query
                    .sublayer
                    .as_deref()
                    .unwrap_or("Tất cả SubLayer");
                egui::ComboBox::from_id_salt("sublayer_filter")
                    .width(200.0)
                    .selected_text(current_sublayer)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.state.query.sublayer,
                            None,
                            "Tất cả SubLayer",
                        );
                        for sub in &sublayers {
                            ui.selectable_value(
                                &mut self.state.query.sublayer,
                                Some(sub.clone()),
                                sub,
                            );
                        }
                    });

                let current_provider = self
                    .state
                    .query
                    .provider
                    .as_deref()
                    .unwrap_or("Tất cả Provider");
                egui::ComboBox::from_id_salt("provider_filter")
                    .width(180.0)
                    .selected_text(current_provider)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.state.query.provider,
                            None,
                            "Tất cả Provider",
                        );
                        for prov in &providers {
                            ui.selectable_value(
                                &mut self.state.query.provider,
                                Some(prov.clone()),
                                prov,
                            );
                        }
                    });

                if ui.button("Xóa bộ lọc").clicked() {
                    self.state.clear_filters();
                }
            });
            ui.add_space(4.0);
        });
    }

    fn render_detail_panel(&mut self, ctx: &egui::Context) {
        let selected = self.state.selected_rule().cloned();
        let current_acl: Option<RuleAclBundle> = selected
            .as_ref()
            .and_then(|r| self.state.current_rule_acl(&r.filter_key).cloned());
        let mut delete_request: Option<String> = None;
        let mut inspect_acl_clicked = false;

        egui::SidePanel::right("detail_panel")
            .resizable(true)
            .default_width(420.0)
            .min_width(300.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.heading("Chi tiết Rule");
                ui.separator();

                let Some(rule) = selected else {
                    ui.label(
                        RichText::new("Chọn một dòng trong bảng để xem thông tin chi tiết, điều kiện lọc và kiểm tra ACL/SDDL.")
                            .color(Color32::GRAY),
                    );
                    return;
                };

                egui::ScrollArea::vertical().show(ui, |ui| {
                    if rule.is_managed() {
                        ui.horizontal(|ui| {
                            badge(ui, "Rule của tôi", Color32::from_rgb(140, 110, 230));
                            if ui
                                .button(
                                    RichText::new("🗑 Xóa rule này")
                                        .color(Color32::from_rgb(235, 95, 95)),
                                )
                                .clicked()
                            {
                                delete_request = Some(rule.filter_key.clone());
                            }
                        });
                    } else {
                        badge(
                            ui,
                            "🔒 Rule hệ thống / bên thứ 3 (Chỉ xem — được bảo vệ)",
                            Color32::from_rgb(140, 145, 155),
                        );
                    }
                    ui.add_space(8.0);
                    render_rule_details(ui, &rule);

                    ui.add_space(12.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(RichText::new("🔐 Bảo mật & ACL (Security Descriptor)").size(14.0));
                            let btn_label = if current_acl.is_some() {
                                "🔄 Tải lại ACL"
                            } else {
                                "🔍 Kiểm tra ACL (SDDL)"
                            };
                            if ui.button(RichText::new(btn_label).strong()).clicked() {
                                inspect_acl_clicked = true;
                            }
                        });
                        ui.add_space(4.0);

                        match current_acl {
                            None => {
                                ui.label(
                                    RichText::new(
                                        "Bấm \"Kiểm tra ACL (SDDL)\" để đọc Owner, quyền xóa/sửa (DACL) và chuỗi SDDL của Rule, SubLayer và Provider.",
                                    )
                                    .small()
                                    .color(Color32::GRAY),
                                );
                            }
                            Some(bundle) => {
                                render_acl_result_section(ui, "1. Rule (Filter)", &bundle.filter_acl);
                                if let Some(ref sub) = bundle.sublayer_acl {
                                    ui.add_space(6.0);
                                    render_acl_result_section(ui, "2. SubLayer chứa rule", sub);
                                }
                                if let Some(ref prov) = bundle.provider_acl {
                                    ui.add_space(6.0);
                                    render_acl_result_section(ui, "3. Provider", prov);
                                }
                            }
                        }
                    });
                });
            });

        if inspect_acl_clicked {
            self.state.load_acl_for_selected_rule();
        }
        if let Some(key) = delete_request {
            self.state.request_delete(&key);
        }
    }

    fn render_rules_table(&mut self, ctx: &egui::Context) {
        let sort_by = self.state.query.sort_by;
        let sort_order = self.state.query.sort_order;
        let selected_key = self.state.selected_filter_key.clone();

        let rows: Vec<WfpRule> = self
            .state
            .filtered_rules()
            .into_iter()
            .cloned()
            .collect();

        let mut clicked_sort: Option<SortColumn> = None;
        let mut clicked_key: Option<String> = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            let text_height = egui::TextStyle::Body.resolve(ui.style()).size + 8.0;

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(72.0).at_least(55.0))
                .column(Column::initial(125.0).at_least(85.0))
                .column(Column::initial(220.0).at_least(120.0))
                .column(Column::initial(210.0).at_least(120.0))
                .column(Column::initial(155.0).at_least(90.0))
                .column(Column::remainder().at_least(65.0))
                .sense(egui::Sense::click())
                .header(24.0, |mut header| {
                    let cols = [
                        ("ID", SortColumn::FilterId),
                        ("Action", SortColumn::Action),
                        ("Tên Rule", SortColumn::Name),
                        ("Layer", SortColumn::Layer),
                        ("Provider", SortColumn::Provider),
                        ("ĐK", SortColumn::ConditionCount),
                    ];
                    for (label, col) in cols {
                        header.col(|ui| {
                            let arrow = if sort_by == col {
                                match sort_order {
                                    SortOrder::Asc => " ▲",
                                    SortOrder::Desc => " ▼",
                                }
                            } else {
                                ""
                            };
                            if ui
                                .button(RichText::new(format!("{}{}", label, arrow)).strong())
                                .clicked()
                            {
                                clicked_sort = Some(col);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_height, rows.len(), |mut row| {
                        let rule = &rows[row.index()];
                        let is_selected = selected_key.as_deref() == Some(rule.filter_key.as_str());
                        row.set_selected(is_selected);

                        row.col(|ui| {
                            ui.monospace(rule.filter_id.to_string());
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(&rule.action)
                                    .strong()
                                    .color(action_color(&rule.action)),
                            );
                        });
                        row.col(|ui| {
                            if rule.is_managed() {
                                ui.label(
                                    RichText::new(format!("★ {}", rule.display_name()))
                                        .color(Color32::from_rgb(175, 145, 250)),
                                );
                            } else {
                                ui.label(rule.display_name());
                            }
                        });
                        row.col(|ui| {
                            ui.label(&rule.layer);
                        });
                        row.col(|ui| {
                            ui.label(rule.provider.as_deref().unwrap_or("-"));
                        });
                        row.col(|ui| {
                            ui.monospace(rule.conditions.len().to_string());
                        });

                        if row.response().clicked() {
                            clicked_key = Some(rule.filter_key.clone());
                        }
                    });
                });
        });

        if let Some(col) = clicked_sort {
            self.state.toggle_sort(col);
        }
        if let Some(key) = clicked_key {
            self.state.selected_filter_key = Some(key);
        }
    }

    // ========================================================================
    // Tab 3: WFP Snapshot Diff Comparison (A vs B)
    // ========================================================================

    fn render_compare_controls(&mut self, ctx: &egui::Context) {
        let label_a = self
            .state
            .compare
            .snapshot_a
            .as_ref()
            .map(|s| format!("{} ({} rules)", s.label, s.rules.len()))
            .unwrap_or_else(|| "<Chưa chọn>".to_string());
        let label_b = self
            .state
            .compare
            .snapshot_b
            .as_ref()
            .map(|s| format!("{} ({} rules)", s.label, s.rules.len()))
            .unwrap_or_else(|| "<Chưa chọn>".to_string());
        let has_report = self.state.compare.report.is_some();
        let prev_opts = self.state.compare.options;

        egui::TopBottomPanel::top("compare_controls").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.strong("Nguồn A (Gốc):");
                ui.label(RichText::new(&label_a).color(Color32::from_rgb(130, 185, 250)));
                if ui.button("📂 File A").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("WFP JSON / CSV", &["json", "csv"])
                        .pick_file()
                    {
                        match self.state.compare.load_a_file(&path) {
                            Ok(msg) => self.state.banner = Some(Banner::Info(msg)),
                            Err(err) => self.state.banner = Some(Banner::Error(err)),
                        }
                    }
                }
                if ui.button("⚡ Live").on_hover_text("Lấy danh sách rule hiện tại trên máy làm Nguồn A").clicked() {
                    let rules = self.state.manager.all_rules().to_vec();
                    let msg = self.state.compare.load_a_live(rules);
                    self.state.banner = Some(Banner::Info(msg));
                }

                ui.separator();
                if ui.button("⇄ Đảo A/B").clicked() {
                    self.state.compare.swap();
                }
                ui.separator();

                ui.strong("Nguồn B (So sánh):");
                ui.label(RichText::new(&label_b).color(Color32::from_rgb(140, 215, 160)));
                if ui.button("📂 File B").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("WFP JSON / CSV", &["json", "csv"])
                        .pick_file()
                    {
                        match self.state.compare.load_b_file(&path) {
                            Ok(msg) => self.state.banner = Some(Banner::Info(msg)),
                            Err(err) => self.state.banner = Some(Banner::Error(err)),
                        }
                    }
                }
                if ui.button("⚡ Live").on_hover_text("Lấy danh sách rule hiện tại trên máy làm Nguồn B").clicked() {
                    let rules = self.state.manager.all_rules().to_vec();
                    let msg = self.state.compare.load_b_live(rules);
                    self.state.banner = Some(Banner::Info(msg));
                }

                ui.separator();
                if ui
                    .add_enabled(has_report, egui::Button::new("📝 Xuất Markdown"))
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("wfp_diff_report.md")
                        .add_filter("Markdown", &["md"])
                        .save_file()
                    {
                        match self.state.compare.export_markdown(&path) {
                            Ok(msg) => self.state.banner = Some(Banner::Info(msg)),
                            Err(err) => self.state.banner = Some(Banner::Error(err)),
                        }
                    }
                }
                if ui
                    .add_enabled(has_report, egui::Button::new("📄 Xuất Diff JSON"))
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("wfp_diff_report.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        match self.state.compare.export_json(&path) {
                            Ok(msg) => self.state.banner = Some(Banner::Info(msg)),
                            Err(err) => self.state.banner = Some(Banner::Error(err)),
                        }
                    }
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Chế độ khớp:");
                egui::ComboBox::from_id_salt("diff_mode_combo")
                    .selected_text(self.state.compare.options.mode.label())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut self.state.compare.options.mode,
                            DiffMode::Smart,
                            DiffMode::Smart.label(),
                        );
                        ui.selectable_value(
                            &mut self.state.compare.options.mode,
                            DiffMode::StrictByKey,
                            DiffMode::StrictByKey.label(),
                        );
                    });

                ui.checkbox(
                    &mut self.state.compare.options.ignore_filter_id,
                    "Bỏ qua Filter ID",
                );
                ui.checkbox(
                    &mut self.state.compare.options.ignore_effective_weight,
                    "Bỏ qua Effective Weight",
                );
                ui.checkbox(
                    &mut self.state.compare.options.ignore_condition_order,
                    "Bỏ qua thứ tự Condition",
                );

                ui.separator();
                ui.label("Tìm:");
                ui.add(
                    TextEdit::singleline(&mut self.state.compare.search)
                        .desired_width(200.0)
                        .hint_text("Tên, Layer, IP, Port..."),
                );
            });

            if let Some(ref report) = self.state.compare.report {
                let s = &report.summary;
                let diff_total = s.added + s.removed + s.modified;
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let filters = [
                        (
                            DiffStatusFilter::DifferencesOnly,
                            format!("Khác biệt ({})", diff_total),
                            Color32::from_rgb(100, 160, 240),
                        ),
                        (
                            DiffStatusFilter::Added,
                            format!("+ Thêm mới ({})", s.added),
                            diff_status_color(DiffStatus::Added),
                        ),
                        (
                            DiffStatusFilter::Removed,
                            format!("- Bị xóa ({})", s.removed),
                            diff_status_color(DiffStatus::Removed),
                        ),
                        (
                            DiffStatusFilter::Modified,
                            format!("~ Thay đổi ({})", s.modified),
                            diff_status_color(DiffStatus::Modified),
                        ),
                        (
                            DiffStatusFilter::Unchanged,
                            format!("= Giống nhau ({})", s.unchanged),
                            diff_status_color(DiffStatus::Unchanged),
                        ),
                        (
                            DiffStatusFilter::All,
                            format!("Tất cả ({})", report.entries.len()),
                            Color32::LIGHT_GRAY,
                        ),
                    ];
                    for (filt, text, color) in filters {
                        let active = self.state.compare.status_filter == filt;
                        let rt = if active {
                            RichText::new(text).strong().color(color)
                        } else {
                            RichText::new(text).color(color.linear_multiply(0.8))
                        };
                        if ui.selectable_label(active, rt).clicked() {
                            self.state.compare.status_filter = filt;
                        }
                    }
                });
            }
            ui.add_space(4.0);
        });

        if self.state.compare.options != prev_opts {
            self.state.compare.recompute();
        }
    }

    fn render_compare_detail_panel(&mut self, ctx: &egui::Context) {
        let selected = self.state.compare.selected_entry().cloned();

        egui::SidePanel::right("compare_detail_panel")
            .resizable(true)
            .default_width(450.0)
            .min_width(320.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.heading("Chi tiết So sánh (A ↔ B)");
                ui.separator();

                let Some(entry) = selected else {
                    ui.label(
                        RichText::new("Chọn một dòng bên trái để xem chi tiết điểm giống và khác nhau giữa Nguồn A và Nguồn B.")
                            .color(Color32::GRAY),
                    );
                    return;
                };

                egui::ScrollArea::vertical().show(ui, |ui| {
                    render_diff_entry_detail(ui, &entry);
                });
            });
    }

    fn render_compare_table(&mut self, ctx: &egui::Context) {
        let has_report = self.state.compare.report.is_some();
        let selected_idx = self.state.compare.selected_entry_idx;

        let rows: Vec<(usize, RuleDiffEntry)> = self
            .state
            .compare
            .filtered_entries()
            .into_iter()
            .map(|(idx, e)| (idx, e.clone()))
            .collect();

        let mut clicked_idx: Option<usize> = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            if !has_report {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new(
                            "Chọn Nguồn A và Nguồn B ở thanh trên (file JSON/CSV đã xuất hoặc trạng thái Live trên máy) để bắt đầu so sánh.",
                        )
                        .size(15.0)
                        .color(Color32::GRAY),
                    );
                });
                return;
            }

            if rows.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new("Không có rule nào khớp với bộ lọc hiện tại.")
                            .size(14.0)
                            .color(Color32::GRAY),
                    );
                });
                return;
            }

            let text_height = egui::TextStyle::Body.resolve(ui.style()).size + 8.0;

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(95.0).at_least(75.0))
                .column(Column::initial(135.0).at_least(90.0))
                .column(Column::initial(200.0).at_least(110.0))
                .column(Column::initial(195.0).at_least(110.0))
                .column(Column::initial(140.0).at_least(85.0))
                .column(Column::remainder().at_least(100.0))
                .sense(egui::Sense::click())
                .header(24.0, |mut header| {
                    for title in [
                        "Trạng thái",
                        "Action",
                        "Tên Rule",
                        "Layer",
                        "Khớp theo",
                        "Tóm tắt khác biệt",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_height, rows.len(), |mut row| {
                        let (orig_idx, entry) = &rows[row.index()];
                        row.set_selected(selected_idx == Some(*orig_idx));

                        let color = diff_status_color(entry.status);
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "[{}] {}",
                                    entry.status.symbol(),
                                    entry.status.label()
                                ))
                                .strong()
                                .color(color),
                            );
                        });
                        row.col(|ui| {
                            let act = entry.action_summary();
                            ui.label(
                                RichText::new(&act).color(if entry.status == DiffStatus::Modified
                                    && act.contains('→')
                                {
                                    diff_status_color(DiffStatus::Modified)
                                } else {
                                    action_color(&act)
                                }),
                            );
                        });
                        row.col(|ui| {
                            ui.label(entry.display_name());
                        });
                        row.col(|ui| {
                            ui.label(entry.layer());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(entry.matched_by.label()).small().color(Color32::GRAY));
                        });
                        row.col(|ui| {
                            let summary_txt = match entry.status {
                                DiffStatus::Added => "Chỉ có ở Nguồn B".to_string(),
                                DiffStatus::Removed => "Chỉ có ở Nguồn A".to_string(),
                                DiffStatus::Unchanged => "Giống nhau hoàn toàn".to_string(),
                                DiffStatus::Modified => {
                                    let fields: Vec<&str> = entry
                                        .field_changes
                                        .iter()
                                        .map(|f| f.field.as_str())
                                        .collect();
                                    format!("Khác: {}", fields.join(", "))
                                }
                            };
                            ui.label(summary_txt);
                        });

                        if row.response().clicked() {
                            clicked_idx = Some(*orig_idx);
                        }
                    });
                });
        });

        if let Some(idx) = clicked_idx {
            self.state.compare.selected_entry_idx = Some(idx);
        }
    }

    // ========================================================================
    // Tab: Callouts Inspector (FwpmCalloutEnum0)
    // ========================================================================

    fn render_callout_bar(&mut self, ctx: &egui::Context) {
        let total = self.state.manager.all_callouts().len();
        let shown = self.state.filtered_callouts().len();

        egui::TopBottomPanel::top("callout_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                badge(
                    ui,
                    &format!("Hiển thị: {} / {} Callouts", shown, total),
                    Color32::from_rgb(200, 140, 50),
                );
                ui.separator();
                ui.label("Tìm kiếm:");
                ui.add(
                    TextEdit::singleline(&mut self.state.callout_search)
                        .desired_width(260.0)
                        .hint_text("Tên Callout, Layer, Provider, GUID..."),
                );
                if ui.button("Xóa tìm kiếm").clicked() {
                    self.state.callout_search.clear();
                }
                if ui.button("🔄 Làm mới").clicked() {
                    self.state.refresh();
                }
            });
            ui.add_space(4.0);
        });
    }

    fn render_callout_detail_panel(&mut self, ctx: &egui::Context) {
        let selected = self.state.selected_callout().cloned();
        let referencing_rules: Vec<WfpRule> = selected
            .as_ref()
            .map(|c| {
                self.state
                    .manager
                    .rules_referencing_callout(&c.callout_key)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut jump_key: Option<String> = None;

        egui::SidePanel::right("callout_detail_panel")
            .resizable(true)
            .default_width(410.0)
            .min_width(300.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.heading("Chi tiết Callout");
                ui.separator();

                let Some(c) = selected else {
                    ui.label(
                        RichText::new("Chọn một callout trong bảng để xem thông tin driver hook và các rule đang trỏ tới nó.")
                            .color(Color32::GRAY),
                    );
                    return;
                };

                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.label(
                        RichText::new(c.display_name())
                            .strong()
                            .size(16.0)
                            .color(Color32::from_rgb(235, 175, 65)),
                    );
                    if !c.description.is_empty() {
                        ui.add_space(4.0);
                        ui.label(&c.description);
                    }
                    ui.add_space(8.0);
                    egui::Grid::new("callout_meta_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            kv_row(ui, "Callout ID", &c.callout_id.to_string());
                            kv_row(ui, "Callout Key", &c.callout_key);
                            kv_row(ui, "Applicable Layer", &c.applicable_layer);
                            kv_row(ui, "Layer Key", &c.applicable_layer_key);
                            kv_row(
                                ui,
                                "Provider",
                                c.provider.as_deref().unwrap_or("<không có>"),
                            );
                            if let Some(ref pk) = c.provider_key {
                                kv_row(ui, "Provider Key", pk);
                            }
                            kv_row(
                                ui,
                                "Flags",
                                &if c.flags.is_empty() {
                                    "<không có>".to_string()
                                } else {
                                    c.flags.join(", ")
                                },
                            );
                        });

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.strong(format!("Rule đang dùng ({}):", referencing_rules.len()));
                        if !referencing_rules.is_empty()
                            && ui.button("Xem trong Tất cả Rules →").clicked()
                        {
                            jump_key = Some(c.callout_key.clone());
                        }
                    });
                    ui.separator();

                    if referencing_rules.is_empty() {
                        ui.label(
                            RichText::new("Chưa có filter nào tham chiếu tới callout này.")
                                .color(Color32::GRAY),
                        );
                    } else {
                        for r in &referencing_rules {
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.monospace(format!("#{}", r.filter_id));
                                    ui.label(
                                        RichText::new(&r.action)
                                            .strong()
                                            .color(action_color(&r.action)),
                                    );
                                    ui.label(r.display_name());
                                });
                                ui.label(RichText::new(&r.layer).small().color(Color32::GRAY));
                            });
                            ui.add_space(4.0);
                        }
                    }
                });
            });

        if let Some(k) = jump_key {
            self.state.jump_to_rules_for_callout(&k);
        }
    }

    fn render_callouts_table(&mut self, ctx: &egui::Context) {
        let selected_key = self.state.selected_callout_key.clone();
        let rows: Vec<(CalloutInfo, usize)> = self
            .state
            .filtered_callouts()
            .into_iter()
            .map(|c| {
                let count = self
                    .state
                    .manager
                    .rules_referencing_callout(&c.callout_key)
                    .len();
                (c.clone(), count)
            })
            .collect();
        let mut clicked_key: Option<String> = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            if rows.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new("Không có callout nào (hoặc không khớp tìm kiếm).")
                            .size(14.0)
                            .color(Color32::GRAY),
                    );
                });
                return;
            }

            let text_height = egui::TextStyle::Body.resolve(ui.style()).size + 8.0;
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(65.0).at_least(50.0))
                .column(Column::initial(220.0).at_least(120.0))
                .column(Column::initial(215.0).at_least(120.0))
                .column(Column::initial(175.0).at_least(100.0))
                .column(Column::initial(75.0).at_least(55.0))
                .column(Column::remainder().at_least(90.0))
                .sense(egui::Sense::click())
                .header(24.0, |mut header| {
                    for title in [
                        "ID",
                        "Tên Callout",
                        "Applicable Layer",
                        "Provider",
                        "Số Rule",
                        "Flags",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_height, rows.len(), |mut row| {
                        let (c, rule_count) = &rows[row.index()];
                        let is_selected = selected_key
                            .as_deref()
                            .is_some_and(|k| k.eq_ignore_ascii_case(&c.callout_key));
                        row.set_selected(is_selected);

                        row.col(|ui| {
                            ui.monospace(c.callout_id.to_string());
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(c.display_name())
                                    .color(Color32::from_rgb(235, 175, 65)),
                            );
                        });
                        row.col(|ui| {
                            ui.label(&c.applicable_layer);
                        });
                        row.col(|ui| {
                            ui.label(c.provider.as_deref().unwrap_or("-"));
                        });
                        row.col(|ui| {
                            ui.monospace(rule_count.to_string());
                        });
                        row.col(|ui| {
                            ui.label(c.flags.join(", "));
                        });

                        if row.response().clicked() {
                            clicked_key = Some(c.callout_key.clone());
                        }
                    });
                });
        });

        if let Some(key) = clicked_key {
            self.state.selected_callout_key = Some(key);
        }
    }

    // ========================================================================
    // Tab: Layers & SubLayers Inspector (FwpmLayerEnum0 / FwpmSubLayerEnum0)
    // ========================================================================

    fn render_layers_bar(&mut self, ctx: &egui::Context) {
        let total_layers = self.state.manager.all_layers().len();
        let total_sublayers = self.state.manager.all_sublayers().len();
        let shown = match self.state.layer_view_mode {
            LayerViewMode::SubLayers => self.state.filtered_sublayers().len(),
            LayerViewMode::Layers => self.state.filtered_layers().len(),
        };
        let total = match self.state.layer_view_mode {
            LayerViewMode::SubLayers => total_sublayers,
            LayerViewMode::Layers => total_layers,
        };

        egui::TopBottomPanel::top("layers_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(
                    &mut self.state.layer_view_mode,
                    LayerViewMode::SubLayers,
                    format!("SubLayers ({}) — theo Weight ↓", total_sublayers),
                );
                ui.selectable_value(
                    &mut self.state.layer_view_mode,
                    LayerViewMode::Layers,
                    format!("Layers ({})", total_layers),
                );
                ui.separator();
                badge(
                    ui,
                    &format!("Hiển thị: {} / {}", shown, total),
                    Color32::from_rgb(80, 140, 220),
                );
                ui.label("Tìm:");
                ui.add(
                    TextEdit::singleline(&mut self.state.layer_search)
                        .desired_width(240.0)
                        .hint_text("Tên, Provider, Weight, GUID..."),
                );
                if ui.button("Xóa tìm kiếm").clicked() {
                    self.state.layer_search.clear();
                }
                if ui.button("🔄 Làm mới").clicked() {
                    self.state.refresh();
                }
            });
            ui.add_space(4.0);
        });
    }

    fn render_layers_detail_panel(&mut self, ctx: &egui::Context) {
        let mode = self.state.layer_view_mode;
        let sel_sub = self.state.selected_sublayer().cloned();
        let sel_sub_acl = sel_sub
            .as_ref()
            .and_then(|s| self.state.current_sublayer_acl(&s.sublayer_key).cloned());
        let sel_layer = self.state.selected_layer().cloned();
        let mut jump_sublayer: Option<String> = None;
        let mut jump_layer: Option<String> = None;
        let mut add_rule_in_sublayer: Option<String> = None;
        let mut export_sublayer_json_req: Option<(String, String)> = None;
        let mut export_sublayer_csv_req: Option<(String, String)> = None;
        let mut inspect_sub_acl_clicked = false;

        egui::SidePanel::right("layers_detail_panel")
            .resizable(true)
            .default_width(410.0)
            .min_width(300.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.heading(match mode {
                    LayerViewMode::SubLayers => "Chi tiết SubLayer",
                    LayerViewMode::Layers => "Chi tiết Layer",
                });
                ui.separator();

                match mode {
                    LayerViewMode::SubLayers => {
                        let Some(s) = sel_sub else {
                            ui.label(
                                RichText::new("Chọn một SubLayer để xem weight trọng tài (0–65535), Provider, Flags và số rule đang nằm trong đó.")
                                    .color(Color32::GRAY),
                            );
                            return;
                        };
                        let rule_count = self
                            .state
                            .manager
                            .rule_count_for_sublayer_key(&s.sublayer_key);
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.label(
                                RichText::new(s.display_name())
                                    .strong()
                                    .size(16.0)
                                    .color(Color32::from_rgb(130, 185, 250)),
                            );
                            if !s.description.is_empty() {
                                ui.add_space(4.0);
                                ui.label(&s.description);
                            }
                            ui.add_space(8.0);
                            egui::Grid::new("sublayer_meta_grid")
                                .num_columns(2)
                                .striped(true)
                                .spacing([12.0, 6.0])
                                .show(ui, |ui| {
                                    kv_row(
                                        ui,
                                        "Weight (ưu tiên)",
                                        &format!("{} (0x{:04X})", s.weight, s.weight),
                                    );
                                    kv_row(ui, "SubLayer Key", &s.sublayer_key);
                                    kv_row(
                                        ui,
                                        "Provider",
                                        s.provider.as_deref().unwrap_or("<không có>"),
                                    );
                                    if let Some(ref pk) = s.provider_key {
                                        kv_row(ui, "Provider Key", pk);
                                    }
                                    kv_row(
                                        ui,
                                        "Flags",
                                        &if s.flags.is_empty() {
                                            "<không có>".to_string()
                                        } else {
                                            s.flags.join(", ")
                                        },
                                    );
                                    kv_row(ui, "Số rule hiện có", &rule_count.to_string());
                                });

                            ui.add_space(10.0);
                            ui.horizontal_wrapped(|ui| {
                                if rule_count > 0
                                    && ui.button("Xem rules trong SubLayer này →").clicked()
                                {
                                    jump_sublayer = Some(s.name.clone());
                                }
                                if rule_count > 0
                                    && ui.button("📄 Xuất JSON").clicked()
                                {
                                    export_sublayer_json_req =
                                        Some((s.sublayer_key.clone(), s.display_name().to_string()));
                                }
                                if rule_count > 0
                                    && ui.button("📊 Xuất CSV").clicked()
                                {
                                    export_sublayer_csv_req =
                                        Some((s.sublayer_key.clone(), s.display_name().to_string()));
                                }
                                if ui.button("+ Thêm rule vào SubLayer này").clicked() {
                                    add_rule_in_sublayer = Some(s.sublayer_key.clone());
                                }
                            });

                            ui.add_space(12.0);
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong("🔐 Bảo mật & ACL của SubLayer");
                                    let lbl = if sel_sub_acl.is_some() {
                                        "🔄 Tải lại ACL"
                                    } else {
                                        "🔍 Kiểm tra ACL (SDDL)"
                                    };
                                    if ui.button(RichText::new(lbl).strong()).clicked() {
                                        inspect_sub_acl_clicked = true;
                                    }
                                });
                                ui.add_space(4.0);
                                match sel_sub_acl {
                                    None => {
                                        ui.label(
                                            RichText::new(
                                                "Bấm nút trên để xem ai có quyền thêm/xóa rule trong SubLayer này.",
                                            )
                                            .small()
                                            .color(Color32::GRAY),
                                        );
                                    }
                                    Some(ref res) => {
                                        render_acl_result_section(ui, "SubLayer ACL", res);
                                    }
                                }
                            });
                        });
                    }
                    LayerViewMode::Layers => {
                        let Some(l) = sel_layer else {
                            ui.label(
                                RichText::new("Chọn một Layer để xem ID, số trường lọc (fields), flags và số rule đang gắn trên Layer này.")
                                    .color(Color32::GRAY),
                            );
                            return;
                        };
                        let rule_count =
                            self.state.manager.rule_count_for_layer_key(&l.layer_key);
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.label(
                                RichText::new(l.display_name())
                                    .strong()
                                    .size(16.0)
                                    .color(Color32::from_rgb(130, 185, 250)),
                            );
                            if !l.description.is_empty() {
                                ui.add_space(4.0);
                                ui.label(&l.description);
                            }
                            ui.add_space(8.0);
                            egui::Grid::new("layer_meta_grid")
                                .num_columns(2)
                                .striped(true)
                                .spacing([12.0, 6.0])
                                .show(ui, |ui| {
                                    kv_row(ui, "Layer ID", &l.layer_id.to_string());
                                    kv_row(ui, "Layer Key", &l.layer_key);
                                    kv_row(ui, "Số trường điều kiện", &l.field_count.to_string());
                                    kv_row(
                                        ui,
                                        "Flags",
                                        &if l.flags.is_empty() {
                                            "<không có>".to_string()
                                        } else {
                                            l.flags.join(", ")
                                        },
                                    );
                                    kv_row(ui, "Số rule hiện có", &rule_count.to_string());
                                });

                            if rule_count > 0 {
                                ui.add_space(10.0);
                                if ui.button("Xem rules trên Layer này →").clicked() {
                                    jump_layer = Some(l.name.clone());
                                }
                            }
                        });
                    }
                }
            });

        if inspect_sub_acl_clicked {
            self.state.load_acl_for_selected_sublayer();
        }
        if let Some((sub_key, sub_name)) = export_sublayer_json_req {
            let file_name = format!("wfp_sublayer_{}.json", sanitize_filename(&sub_name));
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name(&file_name)
                .add_filter("JSON", &["json"])
                .save_file()
            {
                self.state.export_sublayer_json(&sub_key, &sub_name, &path);
            }
        }
        if let Some((sub_key, sub_name)) = export_sublayer_csv_req {
            let file_name = format!("wfp_sublayer_{}.csv", sanitize_filename(&sub_name));
            if let Some(path) = rfd::FileDialog::new()
                .set_file_name(&file_name)
                .add_filter("CSV", &["csv"])
                .save_file()
            {
                self.state.export_sublayer_csv(&sub_key, &sub_name, &path);
            }
        }
        if let Some(name) = jump_sublayer {
            self.state.jump_to_rules_for_sublayer(&name);
        }
        if let Some(sub_key) = add_rule_in_sublayer {
            self.state.add_form.reset_and_open_with_sublayer(&sub_key);
        }
        if let Some(name) = jump_layer {
            self.state.jump_to_rules_for_layer(&name);
        }
    }

    fn render_layers_table(&mut self, ctx: &egui::Context) {
        let mode = self.state.layer_view_mode;
        let text_height = egui::TextStyle::Body.resolve(&ctx.style()).size + 8.0;

        match mode {
            LayerViewMode::SubLayers => {
                let selected_key = self.state.selected_sublayer_key.clone();
                let rows: Vec<(SubLayerInfo, usize)> = self
                    .state
                    .filtered_sublayers()
                    .into_iter()
                    .map(|s| {
                        let count = self
                            .state
                            .manager
                            .rule_count_for_sublayer_key(&s.sublayer_key);
                        (s.clone(), count)
                    })
                    .collect();
                let mut clicked_key: Option<String> = None;

                egui::CentralPanel::default().show(ctx, |ui| {
                    if rows.is_empty() {
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                RichText::new("Không có SubLayer nào (hoặc không khớp tìm kiếm).")
                                    .size(14.0)
                                    .color(Color32::GRAY),
                            );
                        });
                        return;
                    }

                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(85.0).at_least(65.0))
                        .column(Column::initial(260.0).at_least(140.0))
                        .column(Column::initial(185.0).at_least(100.0))
                        .column(Column::initial(75.0).at_least(55.0))
                        .column(Column::remainder().at_least(90.0))
                        .sense(egui::Sense::click())
                        .header(24.0, |mut header| {
                            for title in ["Weight", "Tên SubLayer", "Provider", "Số Rule", "Flags"]
                            {
                                header.col(|ui| {
                                    ui.strong(title);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(text_height, rows.len(), |mut row| {
                                let (s, rule_count) = &rows[row.index()];
                                let is_selected = selected_key
                                    .as_deref()
                                    .is_some_and(|k| k.eq_ignore_ascii_case(&s.sublayer_key));
                                row.set_selected(is_selected);

                                row.col(|ui| {
                                    ui.monospace(s.weight.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(s.display_name());
                                });
                                row.col(|ui| {
                                    ui.label(s.provider.as_deref().unwrap_or("-"));
                                });
                                row.col(|ui| {
                                    ui.monospace(rule_count.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(s.flags.join(", "));
                                });

                                if row.response().clicked() {
                                    clicked_key = Some(s.sublayer_key.clone());
                                }
                            });
                        });
                });

                if let Some(key) = clicked_key {
                    self.state.selected_sublayer_key = Some(key);
                }
            }
            LayerViewMode::Layers => {
                let selected_key = self.state.selected_layer_key.clone();
                let rows: Vec<(LayerInfo, usize)> = self
                    .state
                    .filtered_layers()
                    .into_iter()
                    .map(|l| {
                        let count = self.state.manager.rule_count_for_layer_key(&l.layer_key);
                        (l.clone(), count)
                    })
                    .collect();
                let mut clicked_key: Option<String> = None;

                egui::CentralPanel::default().show(ctx, |ui| {
                    if rows.is_empty() {
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                RichText::new("Không có Layer nào (hoặc không khớp tìm kiếm).")
                                    .size(14.0)
                                    .color(Color32::GRAY),
                            );
                        });
                        return;
                    }

                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(65.0).at_least(50.0))
                        .column(Column::initial(285.0).at_least(150.0))
                        .column(Column::initial(75.0).at_least(55.0))
                        .column(Column::initial(75.0).at_least(55.0))
                        .column(Column::remainder().at_least(100.0))
                        .sense(egui::Sense::click())
                        .header(24.0, |mut header| {
                            for title in ["ID", "Tên Layer", "Fields", "Số Rule", "Flags"] {
                                header.col(|ui| {
                                    ui.strong(title);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(text_height, rows.len(), |mut row| {
                                let (l, rule_count) = &rows[row.index()];
                                let is_selected = selected_key
                                    .as_deref()
                                    .is_some_and(|k| k.eq_ignore_ascii_case(&l.layer_key));
                                row.set_selected(is_selected);

                                row.col(|ui| {
                                    ui.monospace(l.layer_id.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(l.display_name());
                                });
                                row.col(|ui| {
                                    ui.monospace(l.field_count.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(rule_count.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(l.flags.join(", "));
                                });

                                if row.response().clicked() {
                                    clicked_key = Some(l.layer_key.clone());
                                }
                            });
                        });
                });

                if let Some(key) = clicked_key {
                    self.state.selected_layer_key = Some(key);
                }
            }
        }
    }

    // ========================================================================
    // Shared Modals & Summary Drawer
    // ========================================================================

    fn render_summary_window(&mut self, ctx: &egui::Context) {
        if !self.state.show_summary_drawer {
            return;
        }
        let summary = self.state.summary_filtered();
        egui::Window::new("Thống kê theo Layer & Provider")
            .open(&mut self.state.show_summary_drawer)
            .default_width(420.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(420.0)
                    .show(ui, |ui| {
                        ui.strong("Theo Layer:");
                        for (layer, count) in &summary.by_layer {
                            ui.horizontal(|ui| {
                                ui.monospace(format!("{:>4}", count));
                                ui.label(layer);
                            });
                        }
                        ui.add_space(8.0);
                        ui.strong("Theo Provider:");
                        for (prov, count) in &summary.by_provider {
                            ui.horizontal(|ui| {
                                ui.monospace(format!("{:>4}", count));
                                ui.label(prov);
                            });
                        }
                    });
            });
    }

    fn render_add_rule_modal(&mut self, ctx: &egui::Context) {
        if !self.state.add_form.open {
            return;
        }
        let is_dynamic = self.state.manager.is_dynamic();
        let sublayers: Vec<(String, String, u16)> = self
            .state
            .manager
            .all_sublayers()
            .iter()
            .map(|s| {
                (
                    s.sublayer_key.clone(),
                    s.display_name().to_string(),
                    s.weight,
                )
            })
            .collect();
        let mut should_submit = false;
        let mut should_close = false;

        egui::Window::new("Thêm WFP Rule mới")
            .collapsible(false)
            .resizable(false)
            .default_width(520.0)
            .show(ctx, |ui| {
                egui::Grid::new("add_rule_form_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Tên rule (*):");
                        ui.add(
                            TextEdit::singleline(&mut self.state.add_form.name)
                                .desired_width(300.0)
                                .hint_text("vd: Chặn app X ra ngoài"),
                        );
                        ui.end_row();

                        ui.label("Mô tả:");
                        ui.add(
                            TextEdit::singleline(&mut self.state.add_form.description)
                                .desired_width(300.0)
                                .hint_text("Tùy chọn"),
                        );
                        ui.end_row();

                        ui.label("Hành động:");
                        ui.horizontal(|ui| {
                            ui.radio_value(
                                &mut self.state.add_form.action,
                                RuleAction::Block,
                                RuleAction::Block.label(),
                            );
                            ui.radio_value(
                                &mut self.state.add_form.action,
                                RuleAction::Permit,
                                RuleAction::Permit.label(),
                            );
                        });
                        ui.end_row();

                        ui.label("Tầng WFP (Layer):");
                        egui::ComboBox::from_id_salt("add_rule_layer_kind")
                            .width(260.0)
                            .selected_text(self.state.add_form.layer_kind.label())
                            .show_ui(ui, |ui| {
                                for lk in [
                                    LayerKind::AleAuth,
                                    LayerKind::Transport,
                                    LayerKind::AleConnectRedirect,
                                    LayerKind::AleBindRedirect,
                                ] {
                                    ui.selectable_value(
                                        &mut self.state.add_form.layer_kind,
                                        lk,
                                        lk.label(),
                                    );
                                }
                            });
                        ui.end_row();

                        let uses_dir = self.state.add_form.layer_kind.uses_direction();
                        ui.label("Hướng lưu lượng:");
                        ui.add_enabled_ui(uses_dir, |ui| {
                            ui.horizontal(|ui| {
                                ui.radio_value(
                                    &mut self.state.add_form.direction,
                                    RuleDirection::Outbound,
                                    RuleDirection::Outbound.label(),
                                );
                                ui.radio_value(
                                    &mut self.state.add_form.direction,
                                    RuleDirection::Inbound,
                                    RuleDirection::Inbound.label(),
                                );
                            });
                        });
                        ui.end_row();

                        ui.label("Phiên bản IP:");
                        ui.horizontal(|ui| {
                            ui.radio_value(
                                &mut self.state.add_form.ip_version,
                                IpVersion::Ipv4,
                                IpVersion::Ipv4.label(),
                            );
                            ui.radio_value(
                                &mut self.state.add_form.ip_version,
                                IpVersion::Ipv6,
                                IpVersion::Ipv6.label(),
                            );
                        });
                        ui.end_row();

                        ui.label("Giao thức:");
                        egui::ComboBox::from_id_salt("add_rule_protocol")
                            .selected_text(self.state.add_form.protocol.label())
                            .show_ui(ui, |ui| {
                                for proto in [
                                    ProtocolFilter::Any,
                                    ProtocolFilter::Tcp,
                                    ProtocolFilter::Udp,
                                    ProtocolFilter::Icmp,
                                    ProtocolFilter::IcmpV6,
                                ] {
                                    ui.selectable_value(
                                        &mut self.state.add_form.protocol,
                                        proto,
                                        proto.label(),
                                    );
                                }
                            });
                        ui.end_row();

                        let supports_app = self.state.add_form.layer_kind.supports_app_id();
                        let supports_remote = self
                            .state
                            .add_form
                            .layer_kind
                            .supports_remote_addr_port();

                        ui.label("Ứng dụng (.exe):");
                        ui.add_enabled_ui(supports_app, |ui| {
                            ui.horizontal(|ui| {
                                ui.add(
                                    TextEdit::singleline(&mut self.state.add_form.app_path)
                                        .desired_width(220.0)
                                        .hint_text(if supports_app {
                                            r"C:\Path\to\app.exe"
                                        } else {
                                            "Không hỗ trợ ở tầng Transport"
                                        }),
                                );
                                if ui.button("Chọn file...").clicked() {
                                    if let Some(path) = rfd::FileDialog::new()
                                        .add_filter("Executable", &["exe"])
                                        .pick_file()
                                    {
                                        self.state.add_form.app_path = path.display().to_string();
                                    }
                                }
                            });
                        });
                        ui.end_row();

                        ui.label("Remote IP / CIDR:");
                        ui.add_enabled(
                            supports_remote,
                            TextEdit::singleline(&mut self.state.add_form.remote_cidr)
                                .desired_width(300.0)
                                .hint_text(if supports_remote {
                                    "vd: 1.1.1.1 hoặc 192.168.1.0/24"
                                } else {
                                    "Không hỗ trợ ở Bind Redirect"
                                }),
                        );
                        ui.end_row();

                        ui.label("Remote Port:");
                        ui.add_enabled(
                            supports_remote,
                            TextEdit::singleline(&mut self.state.add_form.remote_port)
                                .desired_width(300.0)
                                .hint_text(if supports_remote {
                                    "vd: 443 hoặc 8000-8080 (cần chọn TCP/UDP)"
                                } else {
                                    "Không hỗ trợ ở Bind Redirect"
                                }),
                        );
                        ui.end_row();

                        ui.label("Local Port:");
                        ui.add(
                            TextEdit::singleline(&mut self.state.add_form.local_port)
                                .desired_width(300.0)
                                .hint_text("vd: 8080 (cần chọn TCP/UDP)"),
                        );
                        ui.end_row();

                        ui.label("Độ ưu tiên (Weight):");
                        ui.add(egui::Slider::new(&mut self.state.add_form.weight, 0..=15));
                        ui.end_row();

                        ui.label("SubLayer đích:");
                        let current_sub_key = self.state.add_form.sublayer_key.trim().to_string();
                        let selected_sub_label = if current_sub_key.is_empty() {
                            "WFP Manager (mặc định)".to_string()
                        } else if let Some((_, name, w)) = sublayers
                            .iter()
                            .find(|(k, _, _)| k.eq_ignore_ascii_case(&current_sub_key))
                        {
                            format!("{} (0x{:04X})", name, w)
                        } else {
                            format!("Tùy chỉnh: {}", current_sub_key)
                        };
                        egui::ComboBox::from_id_salt("add_rule_sublayer")
                            .width(300.0)
                            .selected_text(selected_sub_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.state.add_form.sublayer_key,
                                    String::new(),
                                    "WFP Manager (mặc định)",
                                );
                                for (key, name, w) in &sublayers {
                                    ui.selectable_value(
                                        &mut self.state.add_form.sublayer_key,
                                        key.clone(),
                                        format!("{} (0x{:04X})", name, w),
                                    );
                                }
                            });
                        ui.end_row();

                        ui.label("SubLayer GUID:");
                        ui.add(
                            TextEdit::singleline(&mut self.state.add_form.sublayer_key)
                                .desired_width(300.0)
                                .hint_text("Để trống = SubLayer mặc định của WFP Manager"),
                        );
                        ui.end_row();

                        ui.label("Lưu vĩnh viễn:");
                        ui.add_enabled(
                            !is_dynamic,
                            egui::Checkbox::new(
                                &mut self.state.add_form.persistent,
                                if is_dynamic {
                                    "Tắt ở chế độ Dynamic (tắt app sẽ tự xóa rule)"
                                } else {
                                    "PERSISTENT (giữ lại sau khi khởi động lại máy)"
                                },
                            ),
                        );
                        ui.end_row();
                    });

                if !self.state.add_form.sublayer_key.trim().is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Lưu ý: SubLayer đích phải cho phép quyền ghi (ACL) và tương thích Dynamic/Persistent. Provider vẫn là WFP Manager để xóa lại an toàn.",
                        )
                        .small()
                        .color(Color32::from_rgb(235, 195, 95)),
                    );
                }

                if let Some(ref err) = self.state.add_form.validation_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(Color32::from_rgb(235, 95, 95)));
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Tạo Rule").strong()).clicked() {
                        should_submit = true;
                    }
                    if ui.button("Hủy").clicked() {
                        should_close = true;
                    }
                });
            });

        if should_submit {
            self.state.submit_add_form();
        } else if should_close {
            self.state.add_form.open = false;
            self.state.add_form.validation_error = None;
        }
    }

    fn render_confirm_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(key) = self.state.pending_delete_key.clone() {
            let mut confirm = false;
            let mut cancel = false;

            egui::Window::new("Xác nhận xóa Rule")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!("Bạn có chắc muốn xóa rule {}?", key));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new("Xóa").color(Color32::from_rgb(235, 95, 95)))
                            .clicked()
                        {
                            confirm = true;
                        }
                        if ui.button("Hủy").clicked() {
                            cancel = true;
                        }
                    });
                });

            if confirm {
                self.state.confirm_delete();
            } else if cancel {
                self.state.pending_delete_key = None;
            }
        }

        if self.state.pending_delete_all {
            let count = self.state.summary_all().managed;
            let mut confirm = false;
            let mut cancel = false;

            egui::Window::new("Xác nhận dọn sạch Rules của tôi")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!(
                        "Xóa toàn bộ {} rules do WFP Manager tạo? (Các rule hệ thống không bị ảnh hưởng.)",
                        count
                    ));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(
                                RichText::new("Xóa tất cả").color(Color32::from_rgb(235, 95, 95)),
                            )
                            .clicked()
                        {
                            confirm = true;
                        }
                        if ui.button("Hủy").clicked() {
                            cancel = true;
                        }
                    });
                });

            if confirm {
                self.state.confirm_delete_all_managed();
            } else if cancel {
                self.state.pending_delete_all = false;
            }
        }
    }
}

impl<B: WfpBackend> eframe::App for WfpGuiApp<B> {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.render_top_toolbar(ctx);

        match self.state.tab {
            ActiveTab::CompareRules => {
                self.render_compare_controls(ctx);
                self.render_compare_detail_panel(ctx);
                self.render_compare_table(ctx);
            }
            ActiveTab::Callouts => {
                self.render_callout_bar(ctx);
                self.render_callout_detail_panel(ctx);
                self.render_callouts_table(ctx);
            }
            ActiveTab::Layers => {
                self.render_layers_bar(ctx);
                self.render_layers_detail_panel(ctx);
                self.render_layers_table(ctx);
            }
            ActiveTab::AllRules | ActiveTab::ManagedRules => {
                self.render_filter_bar(ctx);
                self.render_detail_panel(ctx);
                self.render_rules_table(ctx);
                self.render_summary_window(ctx);
                self.render_add_rule_modal(ctx);
                self.render_confirm_dialogs(ctx);
            }
        }
    }
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.linear_multiply(0.22))
        .stroke(egui::Stroke::new(1.0_f32, color))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).strong().color(color));
        });
}

fn action_color(action: &str) -> Color32 {
    if action == "PERMIT" {
        Color32::from_rgb(80, 195, 110)
    } else if action == "BLOCK" {
        Color32::from_rgb(235, 85, 85)
    } else if action.starts_with("CALLOUT") {
        Color32::from_rgb(235, 175, 65)
    } else {
        Color32::LIGHT_GRAY
    }
}

fn diff_status_color(status: DiffStatus) -> Color32 {
    match status {
        DiffStatus::Added => Color32::from_rgb(80, 200, 120),
        DiffStatus::Removed => Color32::from_rgb(235, 90, 90),
        DiffStatus::Modified => Color32::from_rgb(240, 185, 70),
        DiffStatus::Unchanged => Color32::from_rgb(160, 165, 175),
    }
}

fn render_diff_entry_detail(ui: &mut egui::Ui, entry: &RuleDiffEntry) {
    let color = diff_status_color(entry.status);
    ui.horizontal_wrapped(|ui| {
        badge(
            ui,
            &format!("[{}] {}", entry.status.symbol(), entry.status.label()),
            color,
        );
        if entry.status == DiffStatus::Modified || entry.status == DiffStatus::Unchanged {
            ui.label(
                RichText::new(format!("Khớp theo: {}", entry.matched_by.label()))
                    .small()
                    .color(Color32::GRAY),
            );
        }
    });
    ui.add_space(6.0);

    match entry.status {
        DiffStatus::Added => {
            if let Some(ref rb) = entry.rule_b {
                render_rule_details(ui, rb);
            }
        }
        DiffStatus::Removed => {
            if let Some(ref ra) = entry.rule_a {
                render_rule_details(ui, ra);
            }
        }
        DiffStatus::Unchanged => {
            if let Some(ref rb) = entry.rule_b {
                render_rule_details(ui, rb);
            }
        }
        DiffStatus::Modified => {
            ui.strong(format!(
                "Các thuộc tính thay đổi ({}):",
                entry.field_changes.len()
            ));
            ui.add_space(4.0);
            egui::Grid::new("diff_side_by_side")
                .num_columns(3)
                .striped(true)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Trường");
                    ui.strong(RichText::new("Nguồn A (Gốc)").color(Color32::from_rgb(235, 110, 110)));
                    ui.strong(RichText::new("Nguồn B (Mới)").color(Color32::from_rgb(90, 205, 130)));
                    ui.end_row();

                    for fc in &entry.field_changes {
                        ui.label(RichText::new(&fc.field).strong());
                        ui.label(RichText::new(&fc.before).color(Color32::from_rgb(235, 130, 130)));
                        ui.label(RichText::new(&fc.after).color(Color32::from_rgb(100, 215, 140)));
                        ui.end_row();
                    }
                });

            if let Some(ref cdiff) = entry.condition_diff {
                ui.add_space(10.0);
                ui.strong("So sánh Điều kiện lọc (Conditions):");
                ui.separator();

                for c in &cdiff.only_in_a {
                    ui.label(
                        RichText::new(format!("- {} {} {}", c.field, c.match_type, c.value))
                            .monospace()
                            .color(Color32::from_rgb(235, 100, 100)),
                    );
                }
                for c in &cdiff.only_in_b {
                    ui.label(
                        RichText::new(format!("+ {} {} {}", c.field, c.match_type, c.value))
                            .monospace()
                            .color(Color32::from_rgb(90, 210, 130)),
                    );
                }
                for c in &cdiff.common {
                    ui.label(
                        RichText::new(format!("= {} {} {}", c.field, c.match_type, c.value))
                            .monospace()
                            .color(Color32::GRAY),
                    );
                }
            }

            if let Some(ref rb) = entry.rule_b {
                ui.add_space(12.0);
                ui.collapsing("Xem đầy đủ thông tin ở Nguồn B", |ui| {
                    render_rule_details(ui, rb);
                });
            }
            if let Some(ref ra) = entry.rule_a {
                ui.collapsing("Xem đầy đủ thông tin ở Nguồn A", |ui| {
                    render_rule_details(ui, ra);
                });
            }
        }
    }
}

fn render_rule_details(ui: &mut egui::Ui, rule: &WfpRule) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(&rule.action)
                .strong()
                .size(16.0)
                .color(action_color(&rule.action)),
        );
        ui.separator();
        ui.label(RichText::new(rule.display_name()).strong().size(15.0));
    });

    if !rule.description.is_empty() {
        ui.add_space(4.0);
        ui.label(&rule.description);
    }

    ui.add_space(8.0);
    egui::Grid::new("rule_meta_grid")
        .num_columns(2)
        .striped(true)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            kv_row(ui, "Filter ID", &rule.filter_id.to_string());
            kv_row(ui, "Filter Key", &rule.filter_key);
            kv_row(ui, "Layer", &rule.layer);
            kv_row(ui, "SubLayer", &rule.sublayer);
            kv_row(
                ui,
                "Provider",
                rule.provider.as_deref().unwrap_or("<không có>"),
            );
            if let Some(ref callout) = rule.callout {
                kv_row(ui, "Callout", callout);
            }
            if let Some(ref callout_key) = rule.callout_key {
                kv_row(ui, "Callout Key", callout_key);
            }
            kv_row(
                ui,
                "Weight",
                &format!("{} (effective: {})", rule.weight, rule.effective_weight),
            );
            kv_row(
                ui,
                "Flags",
                &if rule.flags.is_empty() {
                    "<không có>".to_string()
                } else {
                    rule.flags.join(", ")
                },
            );
        });

    ui.add_space(10.0);
    ui.strong(format!("Điều kiện lọc ({}):", rule.conditions.len()));
    ui.separator();

    if rule.conditions.is_empty() {
        ui.label(RichText::new("<Khớp tất cả lưu lượng trên layer này>").color(Color32::GRAY));
    } else {
        for (i, cond) in rule.conditions.iter().enumerate() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!("{}. {}", i + 1, cond.field));
                    ui.monospace(&cond.match_type);
                });
                ui.monospace(&cond.value);
                if let Some(ref raw) = cond.raw_value {
                    ui.label(
                        RichText::new(format!("NT Path: {}", raw))
                            .small()
                            .color(Color32::GRAY),
                    );
                }
            });
            ui.add_space(4.0);
        }
    }
}

fn kv_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(RichText::new(label).strong());
    ui.label(value);
    ui.end_row();
}

fn render_acl_result_section(
    ui: &mut egui::Ui,
    title: &str,
    result: &Result<SecurityDescriptorInfo, String>,
) {
    ui.label(RichText::new(title).strong());
    match result {
        Err(err) => {
            ui.label(
                RichText::new(format!("Không đọc được ACL: {}", err))
                    .small()
                    .color(Color32::from_rgb(235, 110, 110)),
            );
        }
        Ok(info) => {
            let verdict_color = match info.admin_can_modify {
                Some(false) => Color32::from_rgb(80, 200, 120),
                Some(true) => Color32::from_rgb(240, 175, 65),
                None => Color32::from_rgb(150, 160, 175),
            };
            badge(ui, &info.summary_label, verdict_color);
            ui.add_space(4.0);

            if let Some(ref owner) = info.owner {
                ui.label(RichText::new(format!("Owner: {}", owner)).small());
            }
            if let Some(ref group) = info.group {
                ui.label(RichText::new(format!("Group: {}", group)).small());
            }
            let dacl_state = if !info.dacl_present {
                "Không có DACL (Mặc định mở)".to_string()
            } else if info.dacl_protected {
                format!("{} mục ACE (Protected — chặn kế thừa)", info.aces.len())
            } else {
                format!("{} mục ACE", info.aces.len())
            };
            ui.label(RichText::new(format!("DACL: {}", dacl_state)).small().color(Color32::GRAY));

            if !info.aces.is_empty() {
                ui.add_space(4.0);
                egui::Grid::new(format!("acl_grid_{}_{}", info.target_kind, info.target_key))
                    .num_columns(3)
                    .striped(true)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Loại");
                        ui.strong("Đối tượng");
                        ui.strong("Quyền");
                        ui.end_row();

                        for ace in &info.aces {
                            let tc = if ace.ace_type == "DENY" {
                                Color32::from_rgb(235, 90, 90)
                            } else {
                                Color32::from_rgb(90, 205, 130)
                            };
                            ui.label(RichText::new(&ace.ace_type).strong().small().color(tc));
                            ui.label(RichText::new(&ace.trustee_name).small());
                            ui.label(
                                RichText::new(ace.rights_summary.join(", "))
                                    .monospace()
                                    .small(),
                            );
                            ui.end_row();
                        }
                    });
            }

            ui.collapsing(format!("Xem chuỗi SDDL gốc ({})", info.target_kind), |ui| {
                ui.horizontal(|ui| {
                    if ui.button("📋 Copy SDDL").clicked() {
                        ui.ctx().copy_text(info.sddl.clone());
                    }
                });
                ui.label(RichText::new(&info.sddl).monospace().small());
            });
        }
    }
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "sublayer".to_string()
    } else {
        trimmed.chars().take(60).collect()
    }
}
