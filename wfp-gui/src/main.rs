mod app;
mod state;

use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};
use wfp_core::{
    CalloutInfo, CreatedRule, GuidKey, LayerInfo, MockWfpBackend, SecurityDescriptorInfo,
    SubLayerInfo, ValidatedRuleSpec, WfpBackend, WfpError, WfpRule, Win32WfpBackend,
};

use app::WfpGuiApp;

/// Fallback backend used if `FwpmEngineOpen0` fails (e.g. non-admin launch)
/// so the GUI still opens cleanly and shows a diagnostic banner instead of crashing.
enum AppBackend {
    Real(Win32WfpBackend),
    Error(MockWfpBackend),
}

impl AppBackend {
    fn open(dynamic: bool) -> Self {
        match Win32WfpBackend::open(dynamic) {
            Ok(b) => Self::Real(b),
            Err(err) => {
                let mut m = MockWfpBackend::failing(err);
                m.dynamic = dynamic;
                Self::Error(m)
            }
        }
    }
}

impl WfpBackend for AppBackend {
    fn is_dynamic(&self) -> bool {
        match self {
            Self::Real(b) => b.is_dynamic(),
            Self::Error(b) => b.is_dynamic(),
        }
    }

    fn list_filters(&self) -> Result<Vec<WfpRule>, WfpError> {
        match self {
            Self::Real(b) => b.list_filters(),
            Self::Error(b) => b.list_filters(),
        }
    }

    fn list_callouts(&self) -> Result<Vec<CalloutInfo>, WfpError> {
        match self {
            Self::Real(b) => b.list_callouts(),
            Self::Error(b) => b.list_callouts(),
        }
    }

    fn list_layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        match self {
            Self::Real(b) => b.list_layers(),
            Self::Error(b) => b.list_layers(),
        }
    }

    fn list_sublayers(&self) -> Result<Vec<SubLayerInfo>, WfpError> {
        match self {
            Self::Real(b) => b.list_sublayers(),
            Self::Error(b) => b.list_sublayers(),
        }
    }

    fn get_filter_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        match self {
            Self::Real(b) => b.get_filter_security(key),
            Self::Error(b) => b.get_filter_security(key),
        }
    }

    fn get_sublayer_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        match self {
            Self::Real(b) => b.get_sublayer_security(key),
            Self::Error(b) => b.get_sublayer_security(key),
        }
    }

    fn get_provider_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        match self {
            Self::Real(b) => b.get_provider_security(key),
            Self::Error(b) => b.get_provider_security(key),
        }
    }

    fn add_filter(&mut self, spec: &ValidatedRuleSpec) -> Result<CreatedRule, WfpError> {
        match self {
            Self::Real(b) => b.add_filter(spec),
            Self::Error(b) => b.add_filter(spec),
        }
    }

    fn delete_filter_by_key(&mut self, key: GuidKey) -> Result<(), WfpError> {
        match self {
            Self::Real(b) => b.delete_filter_by_key(key),
            Self::Error(b) => b.delete_filter_by_key(key),
        }
    }
}

fn setup_vietnamese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "win_ui".to_owned());
            break;
        }
    }

    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("win_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "win_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result<()> {
    // Default to Dynamic session (safe mode: rules auto-cleanup when closing app).
    let backend = AppBackend::open(true);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 780.0])
            .with_min_inner_size([940.0, 580.0])
            .with_title("WFP Manager — Quản lý Windows Filtering Platform"),
        ..Default::default()
    };

    eframe::run_native(
        "WFP Manager",
        options,
        Box::new(move |cc| {
            setup_vietnamese_fonts(&cc.egui_ctx);
            Ok(Box::new(WfpGuiApp::new(
                backend,
                Box::new(AppBackend::open),
            )))
        }),
    )
}
