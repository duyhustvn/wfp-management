use std::fmt;

pub const ERROR_ACCESS_DENIED_CODE: u32 = 5;
pub const FWP_E_ACCESS_DENIED_CODE: u32 = 0x8032_000B;
pub const FWP_E_ALREADY_EXISTS_CODE: u32 = 0x8032_0009;
pub const FWP_E_FILTER_NOT_FOUND_CODE: u32 = 0x8032_0003;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpError {
    Win32 { operation: &'static str, code: u32 },
    Validation(String),
    ProtectedRule(String),
    NotFound(String),
    Io(String),
}

impl WfpError {
    pub fn win32(operation: &'static str, code: u32) -> Self {
        Self::Win32 { operation, code }
    }

    pub fn is_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Win32 { code, .. }
                if *code == ERROR_ACCESS_DENIED_CODE || *code == FWP_E_ACCESS_DENIED_CODE
        )
    }

    pub fn is_already_exists(&self) -> bool {
        matches!(
            self,
            Self::Win32 { code, .. } if *code == FWP_E_ALREADY_EXISTS_CODE
        )
    }
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win32 { operation, code } => {
                write!(
                    f,
                    "{} thất bại với mã lỗi 0x{:08X} ({})",
                    operation, code, code
                )
            }
            Self::Validation(msg) => write!(f, "Dữ liệu không hợp lệ: {}", msg),
            Self::ProtectedRule(msg) => write!(f, "Rule được bảo vệ: {}", msg),
            Self::NotFound(msg) => write!(f, "Không tìm thấy: {}", msg),
            Self::Io(msg) => write!(f, "Lỗi I/O: {}", msg),
        }
    }
}

impl std::error::Error for WfpError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_access_denied_codes() {
        assert!(WfpError::win32("FwpmEngineOpen0", 5).is_access_denied());
        assert!(WfpError::win32("FwpmFilterEnum0", 0x8032_000B).is_access_denied());
        assert!(!WfpError::win32("FwpmFilterEnum0", 87).is_access_denied());
        assert!(!WfpError::Validation("bad".into()).is_access_denied());
    }

    #[test]
    fn detects_already_exists_code() {
        assert!(WfpError::win32("FwpmProviderAdd0", FWP_E_ALREADY_EXISTS_CODE).is_already_exists());
        assert!(!WfpError::win32("FwpmProviderAdd0", 5).is_already_exists());
    }

    #[test]
    fn formats_all_error_variants() {
        let e1 = WfpError::win32("FwpmEngineOpen0", 5).to_string();
        assert!(e1.contains("FwpmEngineOpen0") && e1.contains("0x00000005"));
        assert!(WfpError::Validation("x".into()).to_string().contains("x"));
        assert!(WfpError::ProtectedRule("sys".into()).to_string().contains("sys"));
        assert!(WfpError::NotFound("id".into()).to_string().contains("id"));
        assert!(WfpError::Io("disk".into()).to_string().contains("disk"));
    }
}
