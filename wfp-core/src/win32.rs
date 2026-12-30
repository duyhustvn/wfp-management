use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmCalloutCreateEnumHandle0, FwpmCalloutDestroyEnumHandle0, FwpmCalloutEnum0,
    FwpmCalloutGetByKey0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFilterGetSecurityInfoByKey0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmLayerCreateEnumHandle0, FwpmLayerDestroyEnumHandle0, FwpmLayerEnum0, FwpmLayerGetByKey0,
    FwpmProviderAdd0, FwpmProviderGetByKey0, FwpmProviderGetSecurityInfoByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerCreateEnumHandle0, FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0,
    FwpmSubLayerGetByKey0, FwpmSubLayerGetSecurityInfoByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
    FWPM_CALLOUT0, FWPM_CALLOUT_FLAG_PERSISTENT, FWPM_CALLOUT_FLAG_REGISTERED,
    FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_DIRECTION, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_INTERFACE_TYPE, FWPM_CONDITION_IP_LOCAL_ADDRESS,
    FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_CONDITION_TUNNEL_TYPE, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAGS, FWPM_FILTER_FLAG_BOOTTIME,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_DISABLED,
    FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT, FWPM_FILTER_FLAG_INDEXED,
    FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_ALE_BIND_REDIRECT_V4, FWPM_LAYER_ALE_BIND_REDIRECT_V6,
    FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
    FWPM_LAYER_FLAG_BUFFERED, FWPM_LAYER_FLAG_BUILTIN, FWPM_LAYER_FLAG_CLASSIFY_MOSTLY,
    FWPM_LAYER_FLAG_KERNEL, FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_LAYER_INBOUND_TRANSPORT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_PROVIDER0,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_CALLOUT_INSPECTION,
    FWP_ACTION_CALLOUT_TERMINATING, FWP_ACTION_CALLOUT_UNKNOWN, FWP_ACTION_CONTINUE,
    FWP_ACTION_NONE, FWP_ACTION_NONE_NO_MATCH, FWP_ACTION_PERMIT, FWP_ACTION_TYPE,
    FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_ARRAY6_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_DOUBLE, FWP_EMPTY, FWP_FLOAT, FWP_INT16, FWP_INT32, FWP_INT64,
    FWP_INT8, FWP_MATCH_EQUAL, FWP_MATCH_EQUAL_CASE_INSENSITIVE, FWP_MATCH_FLAGS_ALL_SET,
    FWP_MATCH_FLAGS_ANY_SET, FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_GREATER,
    FWP_MATCH_GREATER_OR_EQUAL, FWP_MATCH_LESS, FWP_MATCH_LESS_OR_EQUAL, FWP_MATCH_NOT_EQUAL,
    FWP_MATCH_NOT_PREFIX, FWP_MATCH_PREFIX, FWP_MATCH_RANGE, FWP_MATCH_TYPE, FWP_RANGE0,
    FWP_RANGE_TYPE, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID, FWP_TOKEN_ACCESS_INFORMATION_TYPE,
    FWP_TOKEN_INFORMATION_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8,
    FWP_UNICODE_STRING_TYPE, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    LookupAccountSidW, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::error::{WfpError, FWP_E_ALREADY_EXISTS_CODE, FWP_E_FILTER_NOT_FOUND_CODE};
use crate::model::{
    CalloutInfo, CreatedRule, IpVersion, LayerInfo, LayerKind, ParsedCidr, PortFilter, RuleAction,
    RuleDirection, SubLayerInfo, ValidatedRuleSpec, WfpCondition, WfpRule,
    MANAGER_DYNAMIC_PROVIDER_KEY_STR, MANAGER_DYNAMIC_PROVIDER_NAME,
    MANAGER_DYNAMIC_SUBLAYER_KEY_STR, MANAGER_DYNAMIC_SUBLAYER_NAME, MANAGER_PROVIDER_KEY_STR,
    MANAGER_PROVIDER_NAME, MANAGER_SUBLAYER_KEY_STR, MANAGER_SUBLAYER_NAME,
};
use crate::resolve::{
    decode_utf16le_bytes, format_hex_preview, format_ip_protocol, format_ipv4_mask,
    format_ipv6_mask, GuidKey, NtPathMapper,
};
use crate::security::{parse_sddl, SecurityDescriptorInfo};

const BATCH_SIZE: u32 = 256;
static GUID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a unique RFC-4122 UUIDv4-formatted `GuidKey` without external dependencies.
pub fn generate_guid() -> GuidKey {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = GUID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;

    let mut s1 = nanos ^ (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ seq;
    s1 = splitmix64(s1);
    let s2 = splitmix64(s1 ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9));

    let d1 = (s1 >> 32) as u32;
    let d2 = ((s1 >> 16) & 0xFFFF) as u16;
    let d3 = (((s1 & 0xFFFF) as u16) & 0x0FFF) | 0x4000; // version 4
    let mut d4 = s2.to_be_bytes();
    d4[0] = (d4[0] & 0x3F) | 0x80; // variant 1

    GuidKey(d1, d2, d3, d4)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Queries Windows DOS drive letters (`A:`..=`Z:`) to NT device paths (`\Device\HarddiskVolumeX`).
pub fn query_dos_drive_mappings() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut buf = [0u16; 512];

    for letter in b'A'..=b'Z' {
        let drive_str = format!("{}:", letter as char);
        let wide_drive: [u16; 3] = [letter as u16, b':' as u16, 0];
        let written = unsafe {
            QueryDosDeviceW(wide_drive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32)
        };
        if written > 0 {
            let end = buf
                .iter()
                .take(written as usize)
                .position(|&c| c == 0)
                .unwrap_or(written as usize);
            if end > 0 {
                let target = String::from_utf16_lossy(&buf[..end]);
                out.push((drive_str, target));
            }
        }
    }
    out
}

/// Resolves an executable file path (`C:\Windows\System32\notepad.exe`) into a WFP AppId blob
/// using `FwpmGetAppIdFromFileName0`, returning the copied raw bytes.
pub fn resolve_app_id_bytes(path: &str) -> Result<Vec<u8>, WfpError> {
    let wide = to_wide_null(path);
    let mut blob_ptr: *mut FWP_BYTE_BLOB = ptr::null_mut();
    let status = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob_ptr) };
    if status != ERROR_SUCCESS {
        unsafe { free_wfp_ptr(blob_ptr) };
        return Err(WfpError::win32("FwpmGetAppIdFromFileName0", status));
    }
    if blob_ptr.is_null() {
        return Err(WfpError::Validation(format!(
            "Không thể lấy App ID từ đường dẫn '{}'",
            path
        )));
    }
    let bytes = unsafe {
        let blob = &*blob_ptr;
        let slice = if blob.data.is_null() || blob.size == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(blob.data, blob.size as usize)
        };
        let owned = slice.to_vec();
        free_wfp_ptr(blob_ptr);
        owned
    };
    Ok(bytes)
}

/// Converts a Windows `PSID` into `DOMAIN\Account (S-1-5-...)` or `S-1-...`.
pub unsafe fn decode_sid_ptr(sid: *mut c_void) -> String {
    if sid.is_null() {
        return "<null SID>".to_string();
    }

    let mut sid_str_ptr: *mut u16 = ptr::null_mut();
    let sid_string = if ConvertSidToStringSidW(sid, &mut sid_str_ptr) != 0 && !sid_str_ptr.is_null()
    {
        let s = pwstr_to_string(sid_str_ptr);
        LocalFree(sid_str_ptr as *mut c_void);
        Some(s)
    } else {
        None
    };

    let mut name_buf = [0u16; 256];
    let mut domain_buf = [0u16; 256];
    let mut name_len = name_buf.len() as u32;
    let mut domain_len = domain_buf.len() as u32;
    let mut sid_use: i32 = 0;

    let ok = LookupAccountSidW(
        ptr::null(),
        sid,
        name_buf.as_mut_ptr(),
        &mut name_len,
        domain_buf.as_mut_ptr(),
        &mut domain_len,
        &mut sid_use,
    );

    if ok != 0 {
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
        let account = if domain.is_empty() {
            name
        } else {
            format!("{}\\{}", domain, name)
        };
        match sid_string {
            Some(s) => format!("{} ({})", account, s),
            None => account,
        }
    } else {
        sid_string.unwrap_or_else(|| "<SID>".to_string())
    }
}

struct WfpTransaction {
    engine: HANDLE,
    committed: bool,
}

impl WfpTransaction {
    fn begin(engine: HANDLE) -> Result<Self, WfpError> {
        let status = unsafe { FwpmTransactionBegin0(engine, 0) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmTransactionBegin0", status));
        }
        Ok(Self {
            engine,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), WfpError> {
        let status = unsafe { FwpmTransactionCommit0(self.engine) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmTransactionCommit0", status));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for WfpTransaction {
    fn drop(&mut self) {
        if !self.committed {
            unsafe {
                FwpmTransactionAbort0(self.engine);
            }
        }
    }
}

pub struct Win32Engine {
    pub(crate) handle: HANDLE,
    pub(crate) dynamic: bool,
    path_mapper: NtPathMapper,
}

// Win32 WFP engine HANDLE is safe to move across threads when serialized.
unsafe impl Send for Win32Engine {}

impl Win32Engine {
    pub fn open(dynamic: bool) -> Result<Self, WfpError> {
        let mut handle: HANDLE = ptr::null_mut();
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        let session_ptr = if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            &session as *const FWPM_SESSION0
        } else {
            ptr::null()
        };

        let status = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                session_ptr,
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmEngineOpen0", status));
        }

        Ok(Self {
            handle,
            dynamic,
            path_mapper: NtPathMapper::from_system(),
        })
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    pub fn list_filters(&self) -> Result<Vec<WfpRule>, WfpError> {
        let enum_guard = FilterEnumHandle::create(self.handle)?;
        let mut cache = LookupCache::default();
        let mut rules = Vec::new();

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
            let mut num_returned: u32 = 0;

            let status = unsafe {
                FwpmFilterEnum0(
                    self.handle,
                    enum_guard.handle,
                    BATCH_SIZE,
                    &mut entries,
                    &mut num_returned,
                )
            };

            if status != ERROR_SUCCESS {
                unsafe { free_wfp_ptr(entries) };
                return Err(WfpError::win32("FwpmFilterEnum0", status));
            }

            if num_returned == 0 || entries.is_null() {
                unsafe { free_wfp_ptr(entries) };
                break;
            }

            let slice = unsafe { std::slice::from_raw_parts(entries, num_returned as usize) };
            for &filter_ptr in slice {
                if !filter_ptr.is_null() {
                    let filter = unsafe { &*filter_ptr };
                    rules.push(self.parse_filter(filter, &mut cache));
                }
            }

            unsafe { free_wfp_ptr(entries) };

            if num_returned < BATCH_SIZE {
                break;
            }
        }

        rules.sort_by_key(|r| r.filter_id);
        Ok(rules)
    }

    pub fn list_callouts(&self) -> Result<Vec<CalloutInfo>, WfpError> {
        let enum_guard = CalloutEnumHandle::create(self.handle)?;
        let mut cache = LookupCache::default();
        let mut callouts = Vec::new();

        loop {
            let mut entries: *mut *mut FWPM_CALLOUT0 = ptr::null_mut();
            let mut num_returned: u32 = 0;

            let status = unsafe {
                FwpmCalloutEnum0(
                    self.handle,
                    enum_guard.handle,
                    BATCH_SIZE,
                    &mut entries,
                    &mut num_returned,
                )
            };

            if status != ERROR_SUCCESS {
                unsafe { free_wfp_ptr(entries) };
                return Err(WfpError::win32("FwpmCalloutEnum0", status));
            }

            if num_returned == 0 || entries.is_null() {
                unsafe { free_wfp_ptr(entries) };
                break;
            }

            let slice = unsafe { std::slice::from_raw_parts(entries, num_returned as usize) };
            for &callout_ptr in slice {
                if !callout_ptr.is_null() {
                    let c = unsafe { &*callout_ptr };
                    callouts.push(self.parse_callout(c, &mut cache));
                }
            }

            unsafe { free_wfp_ptr(entries) };

            if num_returned < BATCH_SIZE {
                break;
            }
        }

        callouts.sort_by_key(|c| c.callout_id);
        Ok(callouts)
    }

    fn parse_callout(&self, callout: &FWPM_CALLOUT0, cache: &mut LookupCache) -> CalloutInfo {
        let name = unsafe { pwstr_to_string(callout.displayData.name) };
        let description = unsafe { pwstr_to_string(callout.displayData.description) };
        let callout_key = GuidKey::from(callout.calloutKey).to_string();
        let applicable_layer_key = GuidKey::from(callout.applicableLayer).to_string();
        let applicable_layer = self.resolve_layer(callout.applicableLayer, cache);

        let (provider, provider_key) = if !callout.providerKey.is_null() {
            let key = unsafe { *callout.providerKey };
            (
                Some(self.resolve_provider(key, cache)),
                Some(GuidKey::from(key).to_string()),
            )
        } else {
            (None, None)
        };

        CalloutInfo {
            callout_id: callout.calloutId,
            callout_key,
            name,
            description,
            applicable_layer,
            applicable_layer_key,
            provider,
            provider_key,
            flags: decode_callout_flags(callout.flags),
        }
    }

    pub fn list_layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        let enum_guard = LayerEnumHandle::create(self.handle)?;
        let mut layers = Vec::new();

        loop {
            let mut entries: *mut *mut FWPM_LAYER0 = ptr::null_mut();
            let mut num_returned: u32 = 0;

            let status = unsafe {
                FwpmLayerEnum0(
                    self.handle,
                    enum_guard.handle,
                    BATCH_SIZE,
                    &mut entries,
                    &mut num_returned,
                )
            };

            if status != ERROR_SUCCESS {
                unsafe { free_wfp_ptr(entries) };
                return Err(WfpError::win32("FwpmLayerEnum0", status));
            }

            if num_returned == 0 || entries.is_null() {
                unsafe { free_wfp_ptr(entries) };
                break;
            }

            let slice = unsafe { std::slice::from_raw_parts(entries, num_returned as usize) };
            for &layer_ptr in slice {
                if !layer_ptr.is_null() {
                    let l = unsafe { &*layer_ptr };
                    layers.push(LayerInfo {
                        layer_id: l.layerId as u32,
                        layer_key: GuidKey::from(l.layerKey).to_string(),
                        name: unsafe { pwstr_to_string(l.displayData.name) },
                        description: unsafe { pwstr_to_string(l.displayData.description) },
                        flags: decode_layer_flags(l.flags),
                        field_count: l.numFields as usize,
                    });
                }
            }

            unsafe { free_wfp_ptr(entries) };

            if num_returned < BATCH_SIZE {
                break;
            }
        }

        layers.sort_by_key(|l| l.layer_id);
        Ok(layers)
    }

    pub fn list_sublayers(&self) -> Result<Vec<SubLayerInfo>, WfpError> {
        let enum_guard = SubLayerEnumHandle::create(self.handle)?;
        let mut cache = LookupCache::default();
        let mut sublayers = Vec::new();

        loop {
            let mut entries: *mut *mut FWPM_SUBLAYER0 = ptr::null_mut();
            let mut num_returned: u32 = 0;

            let status = unsafe {
                FwpmSubLayerEnum0(
                    self.handle,
                    enum_guard.handle,
                    BATCH_SIZE,
                    &mut entries,
                    &mut num_returned,
                )
            };

            if status != ERROR_SUCCESS {
                unsafe { free_wfp_ptr(entries) };
                return Err(WfpError::win32("FwpmSubLayerEnum0", status));
            }

            if num_returned == 0 || entries.is_null() {
                unsafe { free_wfp_ptr(entries) };
                break;
            }

            let slice = unsafe { std::slice::from_raw_parts(entries, num_returned as usize) };
            for &sub_ptr in slice {
                if !sub_ptr.is_null() {
                    let s = unsafe { &*sub_ptr };
                    let (provider, provider_key) = if !s.providerKey.is_null() {
                        let key = unsafe { *s.providerKey };
                        (
                            Some(self.resolve_provider(key, &mut cache)),
                            Some(GuidKey::from(key).to_string()),
                        )
                    } else {
                        (None, None)
                    };
                    sublayers.push(SubLayerInfo {
                        sublayer_key: GuidKey::from(s.subLayerKey).to_string(),
                        name: unsafe { pwstr_to_string(s.displayData.name) },
                        description: unsafe { pwstr_to_string(s.displayData.description) },
                        provider,
                        provider_key,
                        weight: s.weight,
                        flags: decode_sublayer_flags(s.flags),
                    });
                }
            }

            unsafe { free_wfp_ptr(entries) };

            if num_returned < BATCH_SIZE {
                break;
            }
        }

        // Highest arbitration weight first (matches WFP evaluation order).
        sublayers.sort_by(|a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.display_name().to_lowercase().cmp(&b.display_name().to_lowercase()))
        });
        Ok(sublayers)
    }

    pub fn get_filter_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        let guid: GUID = key.into();
        let sec_info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            FwpmFilterGetSecurityInfoByKey0(
                self.handle,
                &guid,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            unsafe { free_wfp_ptr(sd) };
            return Err(WfpError::win32("FwpmFilterGetSecurityInfoByKey0", status));
        }
        let res = security_descriptor_to_info("Filter", &key.to_string(), sd, sec_info);
        unsafe { free_wfp_ptr(sd) };
        res
    }

    pub fn get_sublayer_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        let guid: GUID = key.into();
        let sec_info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            FwpmSubLayerGetSecurityInfoByKey0(
                self.handle,
                &guid,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            unsafe { free_wfp_ptr(sd) };
            return Err(WfpError::win32("FwpmSubLayerGetSecurityInfoByKey0", status));
        }
        let res = security_descriptor_to_info("SubLayer", &key.to_string(), sd, sec_info);
        unsafe { free_wfp_ptr(sd) };
        res
    }

    pub fn get_provider_security(&self, key: GuidKey) -> Result<SecurityDescriptorInfo, WfpError> {
        let guid: GUID = key.into();
        let sec_info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            FwpmProviderGetSecurityInfoByKey0(
                self.handle,
                &guid,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            unsafe { free_wfp_ptr(sd) };
            return Err(WfpError::win32("FwpmProviderGetSecurityInfoByKey0", status));
        }
        let res = security_descriptor_to_info("Provider", &key.to_string(), sd, sec_info);
        unsafe { free_wfp_ptr(sd) };
        res
    }

    /// Ensures our dedicated Provider exists inside the current transaction.
    fn ensure_provider(&self, persistent: bool) -> Result<GUID, WfpError> {
        let (prov_key_str, prov_name) = if self.dynamic {
            (MANAGER_DYNAMIC_PROVIDER_KEY_STR, MANAGER_DYNAMIC_PROVIDER_NAME)
        } else {
            (MANAGER_PROVIDER_KEY_STR, MANAGER_PROVIDER_NAME)
        };

        let provider_guid: GUID = GuidKey::parse(prov_key_str)
            .map_err(WfpError::Validation)?
            .into();

        let mut prov_name_w = to_wide_null(prov_name);
        let mut prov_desc_w = to_wide_null("Managed provider created by wfp-manager");
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = provider_guid;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: prov_name_w.as_mut_ptr(),
            description: prov_desc_w.as_mut_ptr(),
        };
        if persistent && !self.dynamic {
            provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        }

        let status = unsafe { FwpmProviderAdd0(self.handle, &provider, ptr::null_mut()) };
        if status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS_CODE {
            return Err(WfpError::win32("FwpmProviderAdd0", status));
        }

        Ok(provider_guid)
    }

    /// Ensures our dedicated default SubLayer exists inside the current transaction.
    fn ensure_default_sublayer(
        &self,
        provider_guid: &mut GUID,
        persistent: bool,
    ) -> Result<GUID, WfpError> {
        let (sub_key_str, sub_name) = if self.dynamic {
            (
                MANAGER_DYNAMIC_SUBLAYER_KEY_STR,
                MANAGER_DYNAMIC_SUBLAYER_NAME,
            )
        } else {
            (MANAGER_SUBLAYER_KEY_STR, MANAGER_SUBLAYER_NAME)
        };

        let sublayer_guid: GUID = GuidKey::parse(sub_key_str)
            .map_err(WfpError::Validation)?
            .into();

        let mut sub_name_w = to_wide_null(sub_name);
        let mut sub_desc_w = to_wide_null("Managed sublayer created by wfp-manager");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = sublayer_guid;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sub_name_w.as_mut_ptr(),
            description: sub_desc_w.as_mut_ptr(),
        };
        sublayer.providerKey = provider_guid;
        sublayer.weight = 0x7FFF;
        if persistent && !self.dynamic {
            sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        }

        let status = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, ptr::null_mut()) };
        if status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS_CODE {
            return Err(WfpError::win32("FwpmSubLayerAdd0", status));
        }

        Ok(sublayer_guid)
    }

    /// Atomically registers our Provider (and default SubLayer when needed) and adds a custom WFP filter.
    pub fn add_filter(&self, spec: &ValidatedRuleSpec) -> Result<CreatedRule, WfpError> {
        // Resolve App ID before opening the transaction so disk errors fail fast.
        let mut app_id_bytes: Option<Vec<u8>> = match &spec.app_path {
            Some(path) => Some(resolve_app_id_bytes(path)?),
            None => None,
        };

        let tx = WfpTransaction::begin(self.handle)?;
        let mut provider_guid = self.ensure_provider(spec.persistent)?;
        let default_sub_key_str = if self.dynamic {
            MANAGER_DYNAMIC_SUBLAYER_KEY_STR
        } else {
            MANAGER_SUBLAYER_KEY_STR
        };
        let default_sub_key = GuidKey::parse(default_sub_key_str).map_err(WfpError::Validation)?;
        let sublayer_guid: GUID = match spec.sublayer_key {
            Some(target) if target != default_sub_key => target.into(),
            _ => self.ensure_default_sublayer(&mut provider_guid, spec.persistent)?,
        };

        // Backing storage kept alive until `FwpmFilterAdd0` finishes.
        let mut app_blob: Option<FWP_BYTE_BLOB> = None;
        let mut v4_mask_box: Option<Box<FWP_V4_ADDR_AND_MASK>> = None;
        let mut v6_mask_box: Option<Box<FWP_V6_ADDR_AND_MASK>> = None;
        let mut port_ranges: Vec<Box<FWP_RANGE0>> = Vec::new();
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();

        if let Some(ref mut bytes) = app_id_bytes {
            app_blob = Some(FWP_BYTE_BLOB {
                size: bytes.len() as u32,
                data: bytes.as_mut_ptr(),
            });
            let blob_ptr = app_blob.as_mut().unwrap() as *mut FWP_BYTE_BLOB;
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = blob_ptr;
            conditions.push(cond);
        }

        if let Some(proto_num) = spec.protocol.protocol_number() {
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_UINT8;
            cond.conditionValue.Anonymous.uint8 = proto_num;
            conditions.push(cond);
        }

        if let Some(ref cidr) = spec.remote_cidr {
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            cond.matchType = FWP_MATCH_EQUAL;
            match *cidr {
                ParsedCidr::V4 { addr, mask } => {
                    let b = Box::new(FWP_V4_ADDR_AND_MASK { addr, mask });
                    let ptr = b.as_ref() as *const FWP_V4_ADDR_AND_MASK as *mut FWP_V4_ADDR_AND_MASK;
                    v4_mask_box = Some(b);
                    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = ptr;
                }
                ParsedCidr::V6 { addr, prefix_len } => {
                    let b = Box::new(FWP_V6_ADDR_AND_MASK {
                        addr,
                        prefixLength: prefix_len,
                    });
                    let ptr = b.as_ref() as *const FWP_V6_ADDR_AND_MASK as *mut FWP_V6_ADDR_AND_MASK;
                    v6_mask_box = Some(b);
                    cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    cond.conditionValue.Anonymous.v6AddrMask = ptr;
                }
            }
            conditions.push(cond);
        }

        push_port_condition(
            &mut conditions,
            &mut port_ranges,
            FWPM_CONDITION_IP_REMOTE_PORT,
            spec.remote_port,
        );
        push_port_condition(
            &mut conditions,
            &mut port_ranges,
            FWPM_CONDITION_IP_LOCAL_PORT,
            spec.local_port,
        );

        let filter_guid_key = generate_guid();
        let mut name_w = to_wide_null(&spec.name);
        let mut desc_w = to_wide_null(&spec.description);

        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.filterKey = filter_guid_key.into();
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: desc_w.as_mut_ptr(),
        };
        if spec.persistent && !self.dynamic {
            filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        }
        filter.providerKey = &mut provider_guid;
        filter.layerKey = match (spec.layer_kind, spec.direction, spec.ip_version) {
            (LayerKind::AleAuth, RuleDirection::Outbound, IpVersion::Ipv4) => {
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            }
            (LayerKind::AleAuth, RuleDirection::Outbound, IpVersion::Ipv6) => {
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            }
            (LayerKind::AleAuth, RuleDirection::Inbound, IpVersion::Ipv4) => {
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
            }
            (LayerKind::AleAuth, RuleDirection::Inbound, IpVersion::Ipv6) => {
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
            }
            (LayerKind::Transport, RuleDirection::Outbound, IpVersion::Ipv4) => {
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4
            }
            (LayerKind::Transport, RuleDirection::Outbound, IpVersion::Ipv6) => {
                FWPM_LAYER_OUTBOUND_TRANSPORT_V6
            }
            (LayerKind::Transport, RuleDirection::Inbound, IpVersion::Ipv4) => {
                FWPM_LAYER_INBOUND_TRANSPORT_V4
            }
            (LayerKind::Transport, RuleDirection::Inbound, IpVersion::Ipv6) => {
                FWPM_LAYER_INBOUND_TRANSPORT_V6
            }
            (LayerKind::AleConnectRedirect, _, IpVersion::Ipv4) => {
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V4
            }
            (LayerKind::AleConnectRedirect, _, IpVersion::Ipv6) => {
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V6
            }
            (LayerKind::AleBindRedirect, _, IpVersion::Ipv4) => FWPM_LAYER_ALE_BIND_REDIRECT_V4,
            (LayerKind::AleBindRedirect, _, IpVersion::Ipv6) => FWPM_LAYER_ALE_BIND_REDIRECT_V6,
        };
        filter.subLayerKey = sublayer_guid;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = spec.weight;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        };
        filter.action = FWPM_ACTION0 {
            r#type: match spec.action {
                RuleAction::Block => FWP_ACTION_BLOCK,
                RuleAction::Permit => FWP_ACTION_PERMIT,
            },
            Anonymous: unsafe { std::mem::zeroed() },
        };

        let mut filter_id: u64 = 0;
        let status =
            unsafe { FwpmFilterAdd0(self.handle, &filter, ptr::null_mut(), &mut filter_id) };

        // Explicitly keep backing boxes alive past FwpmFilterAdd0.
        let _ = (&app_blob, &v4_mask_box, &v6_mask_box, &port_ranges);

        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmFilterAdd0", status));
        }

        tx.commit()?;

        Ok(CreatedRule {
            filter_id,
            filter_key: filter_guid_key.to_string(),
        })
    }

    pub fn delete_filter_by_key(&self, key: GuidKey) -> Result<(), WfpError> {
        let guid: GUID = key.into();
        let status = unsafe { FwpmFilterDeleteByKey0(self.handle, &guid) };
        if status == FWP_E_FILTER_NOT_FOUND_CODE {
            return Err(WfpError::NotFound(format!("Filter {}", key)));
        }
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmFilterDeleteByKey0", status));
        }
        Ok(())
    }

    fn parse_filter(&self, filter: &FWPM_FILTER0, cache: &mut LookupCache) -> WfpRule {
        let name = unsafe { pwstr_to_string(filter.displayData.name) };
        let description = unsafe { pwstr_to_string(filter.displayData.description) };

        let action_type = filter.action.r#type;
        let action = format_action(action_type).to_string();

        let (callout, callout_key) = if matches!(
            action_type,
            FWP_ACTION_CALLOUT_TERMINATING
                | FWP_ACTION_CALLOUT_INSPECTION
                | FWP_ACTION_CALLOUT_UNKNOWN
        ) {
            let raw_callout_key = unsafe { filter.action.Anonymous.calloutKey };
            let key_str = GuidKey::from(raw_callout_key).to_string();
            (
                Some(self.resolve_callout(raw_callout_key, cache)),
                Some(key_str),
            )
        } else {
            (None, None)
        };

        let layer_key = GuidKey::from(filter.layerKey).to_string();
        let sublayer_key = GuidKey::from(filter.subLayerKey).to_string();
        let layer = self.resolve_layer(filter.layerKey, cache);
        let sublayer = self.resolve_sublayer(filter.subLayerKey, cache);

        let (provider, provider_key) = if !filter.providerKey.is_null() {
            let key = unsafe { *filter.providerKey };
            (
                Some(self.resolve_provider(key, cache)),
                Some(GuidKey::from(key).to_string()),
            )
        } else {
            (None, None)
        };

        let conditions = if filter.numFilterConditions > 0 && !filter.filterCondition.is_null() {
            let slice = unsafe {
                std::slice::from_raw_parts(
                    filter.filterCondition,
                    filter.numFilterConditions as usize,
                )
            };
            slice
                .iter()
                .map(|c| parse_condition(c, &self.path_mapper))
                .collect()
        } else {
            Vec::new()
        };

        WfpRule {
            filter_id: filter.filterId,
            filter_key: GuidKey::from(filter.filterKey).to_string(),
            name,
            description,
            action,
            callout,
            callout_key,
            layer,
            layer_key,
            sublayer,
            sublayer_key,
            provider,
            provider_key,
            weight: format_fwp_value(&filter.weight),
            effective_weight: format_fwp_value(&filter.effectiveWeight),
            flags: decode_flags(filter.flags),
            conditions,
        }
    }

    fn resolve_layer(&self, key: GUID, cache: &mut LookupCache) -> String {
        let g = GuidKey::from(key);
        if let Some(name) = cache.layers.get(&g) {
            return name.clone();
        }
        let mut ptr_obj: *mut FWPM_LAYER0 = ptr::null_mut();
        let status = unsafe { FwpmLayerGetByKey0(self.handle, &key, &mut ptr_obj) };
        let resolved = if status == ERROR_SUCCESS && !ptr_obj.is_null() {
            let s = unsafe { pwstr_to_string((*ptr_obj).displayData.name) };
            unsafe { free_wfp_ptr(ptr_obj) };
            if s.is_empty() {
                g.to_string()
            } else {
                s
            }
        } else {
            g.to_string()
        };
        cache.layers.insert(g, resolved.clone());
        resolved
    }

    fn resolve_sublayer(&self, key: GUID, cache: &mut LookupCache) -> String {
        let g = GuidKey::from(key);
        if let Some(name) = cache.sublayers.get(&g) {
            return name.clone();
        }
        let mut ptr_obj: *mut FWPM_SUBLAYER0 = ptr::null_mut();
        let status = unsafe { FwpmSubLayerGetByKey0(self.handle, &key, &mut ptr_obj) };
        let resolved = if status == ERROR_SUCCESS && !ptr_obj.is_null() {
            let s = unsafe { pwstr_to_string((*ptr_obj).displayData.name) };
            unsafe { free_wfp_ptr(ptr_obj) };
            if s.is_empty() {
                g.to_string()
            } else {
                s
            }
        } else {
            g.to_string()
        };
        cache.sublayers.insert(g, resolved.clone());
        resolved
    }

    fn resolve_provider(&self, key: GUID, cache: &mut LookupCache) -> String {
        let g = GuidKey::from(key);
        if let Some(name) = cache.providers.get(&g) {
            return name.clone();
        }
        let mut ptr_obj: *mut FWPM_PROVIDER0 = ptr::null_mut();
        let status = unsafe { FwpmProviderGetByKey0(self.handle, &key, &mut ptr_obj) };
        let resolved = if status == ERROR_SUCCESS && !ptr_obj.is_null() {
            let s = unsafe { pwstr_to_string((*ptr_obj).displayData.name) };
            unsafe { free_wfp_ptr(ptr_obj) };
            if s.is_empty() {
                g.to_string()
            } else {
                s
            }
        } else {
            g.to_string()
        };
        cache.providers.insert(g, resolved.clone());
        resolved
    }

    fn resolve_callout(&self, key: GUID, cache: &mut LookupCache) -> String {
        let g = GuidKey::from(key);
        if let Some(name) = cache.callouts.get(&g) {
            return name.clone();
        }
        let mut ptr_obj: *mut FWPM_CALLOUT0 = ptr::null_mut();
        let status = unsafe { FwpmCalloutGetByKey0(self.handle, &key, &mut ptr_obj) };
        let resolved = if status == ERROR_SUCCESS && !ptr_obj.is_null() {
            let s = unsafe { pwstr_to_string((*ptr_obj).displayData.name) };
            unsafe { free_wfp_ptr(ptr_obj) };
            if s.is_empty() {
                g.to_string()
            } else {
                s
            }
        } else {
            g.to_string()
        };
        cache.callouts.insert(g, resolved.clone());
        resolved
    }
}

fn push_port_condition(
    conditions: &mut Vec<FWPM_FILTER_CONDITION0>,
    port_ranges: &mut Vec<Box<FWP_RANGE0>>,
    field_key: GUID,
    port: PortFilter,
) {
    match port {
        PortFilter::Any => {}
        PortFilter::Single(p) => {
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = field_key;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_UINT16;
            cond.conditionValue.Anonymous.uint16 = p;
            conditions.push(cond);
        }
        PortFilter::Range { start, end } => {
            let mut range: FWP_RANGE0 = unsafe { std::mem::zeroed() };
            range.valueLow.r#type = FWP_UINT16;
            range.valueLow.Anonymous.uint16 = start;
            range.valueHigh.r#type = FWP_UINT16;
            range.valueHigh.Anonymous.uint16 = end;
            let b = Box::new(range);
            let ptr = b.as_ref() as *const FWP_RANGE0 as *mut FWP_RANGE0;
            port_ranges.push(b);

            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = field_key;
            cond.matchType = FWP_MATCH_RANGE;
            cond.conditionValue.r#type = FWP_RANGE_TYPE;
            cond.conditionValue.Anonymous.rangeValue = ptr;
            conditions.push(cond);
        }
    }
}

impl Drop for Win32Engine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmEngineClose0(self.handle);
            }
        }
    }
}

struct FilterEnumHandle {
    engine: HANDLE,
    handle: HANDLE,
}

impl FilterEnumHandle {
    fn create(engine: HANDLE) -> Result<Self, WfpError> {
        let mut handle: HANDLE = ptr::null_mut();
        let status = unsafe { FwpmFilterCreateEnumHandle0(engine, ptr::null(), &mut handle) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmFilterCreateEnumHandle0", status));
        }
        Ok(Self { engine, handle })
    }
}

impl Drop for FilterEnumHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmFilterDestroyEnumHandle0(self.engine, self.handle);
            }
        }
    }
}

struct CalloutEnumHandle {
    engine: HANDLE,
    handle: HANDLE,
}

impl CalloutEnumHandle {
    fn create(engine: HANDLE) -> Result<Self, WfpError> {
        let mut handle: HANDLE = ptr::null_mut();
        let status = unsafe { FwpmCalloutCreateEnumHandle0(engine, ptr::null(), &mut handle) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmCalloutCreateEnumHandle0", status));
        }
        Ok(Self { engine, handle })
    }
}

impl Drop for CalloutEnumHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmCalloutDestroyEnumHandle0(self.engine, self.handle);
            }
        }
    }
}

fn decode_callout_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    let table: [(u32, &str); 3] = [
        (FWPM_CALLOUT_FLAG_PERSISTENT, "PERSISTENT"),
        (
            FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT,
            "USES_PROVIDER_CONTEXT",
        ),
        (FWPM_CALLOUT_FLAG_REGISTERED, "REGISTERED"),
    ];
    for (bit, label) in table {
        if flags & bit != 0 {
            out.push(label.to_string());
        }
    }
    out
}

struct LayerEnumHandle {
    engine: HANDLE,
    handle: HANDLE,
}

impl LayerEnumHandle {
    fn create(engine: HANDLE) -> Result<Self, WfpError> {
        let mut handle: HANDLE = ptr::null_mut();
        let status = unsafe { FwpmLayerCreateEnumHandle0(engine, ptr::null(), &mut handle) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmLayerCreateEnumHandle0", status));
        }
        Ok(Self { engine, handle })
    }
}

impl Drop for LayerEnumHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmLayerDestroyEnumHandle0(self.engine, self.handle);
            }
        }
    }
}

struct SubLayerEnumHandle {
    engine: HANDLE,
    handle: HANDLE,
}

impl SubLayerEnumHandle {
    fn create(engine: HANDLE) -> Result<Self, WfpError> {
        let mut handle: HANDLE = ptr::null_mut();
        let status = unsafe { FwpmSubLayerCreateEnumHandle0(engine, ptr::null(), &mut handle) };
        if status != ERROR_SUCCESS {
            return Err(WfpError::win32("FwpmSubLayerCreateEnumHandle0", status));
        }
        Ok(Self { engine, handle })
    }
}

impl Drop for SubLayerEnumHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmSubLayerDestroyEnumHandle0(self.engine, self.handle);
            }
        }
    }
}

fn decode_layer_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    let table: [(u32, &str); 4] = [
        (FWPM_LAYER_FLAG_KERNEL, "KERNEL"),
        (FWPM_LAYER_FLAG_BUILTIN, "BUILTIN"),
        (FWPM_LAYER_FLAG_CLASSIFY_MOSTLY, "CLASSIFY_MOSTLY"),
        (FWPM_LAYER_FLAG_BUFFERED, "BUFFERED"),
    ];
    for (bit, label) in table {
        if flags & bit != 0 {
            out.push(label.to_string());
        }
    }
    out
}

fn decode_sublayer_flags(flags: u32) -> Vec<String> {
    let mut out = Vec::new();
    if flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0 {
        out.push("PERSISTENT".to_string());
    }
    out
}

#[derive(Default)]
struct LookupCache {
    layers: HashMap<GuidKey, String>,
    sublayers: HashMap<GuidKey, String>,
    providers: HashMap<GuidKey, String>,
    callouts: HashMap<GuidKey, String>,
}

pub(crate) unsafe fn free_wfp_ptr<T>(p: *mut T) {
    if !p.is_null() {
        let mut raw = p as *mut c_void;
        FwpmFreeMemory0(&mut raw);
    }
}

fn security_descriptor_to_info(
    kind: &str,
    key: &str,
    sd: PSECURITY_DESCRIPTOR,
    sec_info: u32,
) -> Result<SecurityDescriptorInfo, WfpError> {
    if sd.is_null() {
        return Ok(parse_sddl(kind, key, ""));
    }
    let mut sddl_ptr: *mut u16 = ptr::null_mut();
    let mut sddl_len: u32 = 0;
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            sec_info,
            &mut sddl_ptr,
            &mut sddl_len,
        )
    };
    if ok == 0 || sddl_ptr.is_null() {
        return Err(WfpError::Validation(format!(
            "Không chuyển đổi được Security Descriptor của {} sang SDDL.",
            kind
        )));
    }
    let sddl = unsafe { pwstr_to_string(sddl_ptr) };
    unsafe {
        LocalFree(sddl_ptr as *mut c_void);
    }
    Ok(parse_sddl(kind, key, &sddl))
}

pub(crate) unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

fn format_action(action: FWP_ACTION_TYPE) -> &'static str {
    match action {
        FWP_ACTION_BLOCK => "BLOCK",
        FWP_ACTION_PERMIT => "PERMIT",
        FWP_ACTION_CALLOUT_TERMINATING => "CALLOUT_TERMINATING",
        FWP_ACTION_CALLOUT_INSPECTION => "CALLOUT_INSPECTION",
        FWP_ACTION_CALLOUT_UNKNOWN => "CALLOUT_UNKNOWN",
        FWP_ACTION_CONTINUE => "CONTINUE",
        FWP_ACTION_NONE => "NONE",
        FWP_ACTION_NONE_NO_MATCH => "NONE_NO_MATCH",
        _ => "UNKNOWN",
    }
}

fn decode_flags(flags: FWPM_FILTER_FLAGS) -> Vec<String> {
    let mut out = Vec::new();
    if flags & FWPM_FILTER_FLAG_PERSISTENT != 0 {
        out.push("PERSISTENT".to_string());
    }
    if flags & FWPM_FILTER_FLAG_BOOTTIME != 0 {
        out.push("BOOTTIME".to_string());
    }
    if flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT != 0 {
        out.push("HAS_PROVIDER_CONTEXT".to_string());
    }
    if flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0 {
        out.push("CLEAR_ACTION_RIGHT".to_string());
    }
    if flags & FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED != 0 {
        out.push("PERMIT_IF_CALLOUT_UNREGISTERED".to_string());
    }
    if flags & FWPM_FILTER_FLAG_DISABLED != 0 {
        out.push("DISABLED".to_string());
    }
    if flags & FWPM_FILTER_FLAG_INDEXED != 0 {
        out.push("INDEXED".to_string());
    }
    out
}

fn parse_condition(cond: &FWPM_FILTER_CONDITION0, mapper: &NtPathMapper) -> WfpCondition {
    let field_guid = GuidKey::from(cond.fieldKey);
    let field = resolve_condition_field_name(field_guid);
    let match_type = format_match_type(cond.matchType).to_string();
    let (value, raw_value) = format_condition_value(field_guid, &cond.conditionValue, mapper);
    WfpCondition {
        field,
        match_type,
        value,
        raw_value,
    }
}

fn resolve_condition_field_name(key: GuidKey) -> String {
    let known: &[(GUID, &str)] = &[
        (FWPM_CONDITION_ALE_APP_ID, "ALE_APP_ID"),
        (FWPM_CONDITION_ALE_USER_ID, "ALE_USER_ID"),
        (FWPM_CONDITION_ALE_PACKAGE_ID, "ALE_PACKAGE_ID"),
        (FWPM_CONDITION_IP_LOCAL_ADDRESS, "IP_LOCAL_ADDRESS"),
        (FWPM_CONDITION_IP_REMOTE_ADDRESS, "IP_REMOTE_ADDRESS"),
        (FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE, "IP_LOCAL_ADDRESS_TYPE"),
        (FWPM_CONDITION_IP_LOCAL_PORT, "IP_LOCAL_PORT"),
        (FWPM_CONDITION_IP_REMOTE_PORT, "IP_REMOTE_PORT"),
        (FWPM_CONDITION_IP_PROTOCOL, "IP_PROTOCOL"),
        (FWPM_CONDITION_IP_LOCAL_INTERFACE, "IP_LOCAL_INTERFACE"),
        (FWPM_CONDITION_DIRECTION, "DIRECTION"),
        (FWPM_CONDITION_FLAGS, "FLAGS"),
        (FWPM_CONDITION_INTERFACE_TYPE, "INTERFACE_TYPE"),
        (FWPM_CONDITION_TUNNEL_TYPE, "TUNNEL_TYPE"),
    ];

    for &(guid, name) in known {
        if GuidKey::from(guid) == key {
            return name.to_string();
        }
    }
    key.to_string()
}

fn format_match_type(match_type: FWP_MATCH_TYPE) -> &'static str {
    match match_type {
        FWP_MATCH_EQUAL => "==",
        FWP_MATCH_GREATER => ">",
        FWP_MATCH_LESS => "<",
        FWP_MATCH_GREATER_OR_EQUAL => ">=",
        FWP_MATCH_LESS_OR_EQUAL => "<=",
        FWP_MATCH_RANGE => "RANGE",
        FWP_MATCH_FLAGS_ALL_SET => "FLAGS_ALL_SET",
        FWP_MATCH_FLAGS_ANY_SET => "FLAGS_ANY_SET",
        FWP_MATCH_FLAGS_NONE_SET => "FLAGS_NONE_SET",
        FWP_MATCH_EQUAL_CASE_INSENSITIVE => "== (ci)",
        FWP_MATCH_NOT_EQUAL => "!=",
        FWP_MATCH_PREFIX => "PREFIX",
        FWP_MATCH_NOT_PREFIX => "NOT_PREFIX",
        _ => "UNKNOWN_MATCH",
    }
}

fn format_fwp_value(val: &FWP_VALUE0) -> String {
    unsafe {
        match val.r#type {
            FWP_EMPTY => "EMPTY".to_string(),
            FWP_UINT8 => val.Anonymous.uint8.to_string(),
            FWP_UINT16 => val.Anonymous.uint16.to_string(),
            FWP_UINT32 => val.Anonymous.uint32.to_string(),
            FWP_UINT64 => {
                if val.Anonymous.uint64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.uint64).to_string()
                }
            }
            FWP_INT8 => val.Anonymous.int8.to_string(),
            FWP_INT16 => val.Anonymous.int16.to_string(),
            FWP_INT32 => val.Anonymous.int32.to_string(),
            FWP_INT64 => {
                if val.Anonymous.int64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.int64).to_string()
                }
            }
            FWP_FLOAT => val.Anonymous.float32.to_string(),
            FWP_DOUBLE => {
                if val.Anonymous.double64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.double64).to_string()
                }
            }
            FWP_BYTE_ARRAY16_TYPE => {
                if val.Anonymous.byteArray16.is_null() {
                    "null".to_string()
                } else {
                    Ipv6Addr::from((*val.Anonymous.byteArray16).byteArray16).to_string()
                }
            }
            FWP_BYTE_BLOB_TYPE => {
                if val.Anonymous.byteBlob.is_null() {
                    "null".to_string()
                } else {
                    let blob = &*val.Anonymous.byteBlob;
                    let bytes = if blob.data.is_null() || blob.size == 0 {
                        &[][..]
                    } else {
                        std::slice::from_raw_parts(blob.data, blob.size as usize)
                    };
                    format_hex_preview(bytes, 24)
                }
            }
            FWP_UNICODE_STRING_TYPE => pwstr_to_string(val.Anonymous.unicodeString),
            FWP_BYTE_ARRAY6_TYPE => {
                if val.Anonymous.byteArray6.is_null() {
                    "null".to_string()
                } else {
                    let b = (*val.Anonymous.byteArray6).byteArray6;
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    )
                }
            }
            FWP_SID => decode_sid_ptr(val.Anonymous.sid as *mut c_void),
            FWP_SECURITY_DESCRIPTOR_TYPE => "<SECURITY_DESCRIPTOR>".to_string(),
            FWP_TOKEN_INFORMATION_TYPE => "<TOKEN_INFO>".to_string(),
            FWP_TOKEN_ACCESS_INFORMATION_TYPE => "<TOKEN_ACCESS_INFO>".to_string(),
            other => format!("<type={}>", other),
        }
    }
}

fn format_condition_value(
    field: GuidKey,
    val: &FWP_CONDITION_VALUE0,
    mapper: &NtPathMapper,
) -> (String, Option<String>) {
    let is_app_id = field == GuidKey::from(FWPM_CONDITION_ALE_APP_ID);
    let is_protocol = field == GuidKey::from(FWPM_CONDITION_IP_PROTOCOL);

    unsafe {
        match val.r#type {
            FWP_EMPTY => ("EMPTY".to_string(), None),
            FWP_UINT8 => {
                let v = val.Anonymous.uint8;
                let s = if is_protocol {
                    format_ip_protocol(v)
                } else {
                    v.to_string()
                };
                (s, None)
            }
            FWP_UINT16 => (val.Anonymous.uint16.to_string(), None),
            FWP_UINT32 => {
                let v = val.Anonymous.uint32;
                let s = if field == GuidKey::from(FWPM_CONDITION_IP_LOCAL_ADDRESS)
                    || field == GuidKey::from(FWPM_CONDITION_IP_REMOTE_ADDRESS)
                {
                    Ipv4Addr::from(v).to_string()
                } else if field == GuidKey::from(FWPM_CONDITION_FLAGS) {
                    format!("0x{:08x}", v)
                } else {
                    v.to_string()
                };
                (s, None)
            }
            FWP_UINT64 => {
                let s = if val.Anonymous.uint64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.uint64).to_string()
                };
                (s, None)
            }
            FWP_INT8 => (val.Anonymous.int8.to_string(), None),
            FWP_INT16 => (val.Anonymous.int16.to_string(), None),
            FWP_INT32 => (val.Anonymous.int32.to_string(), None),
            FWP_INT64 => {
                let s = if val.Anonymous.int64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.int64).to_string()
                };
                (s, None)
            }
            FWP_FLOAT => (val.Anonymous.float32.to_string(), None),
            FWP_DOUBLE => {
                let s = if val.Anonymous.double64.is_null() {
                    "null".to_string()
                } else {
                    (*val.Anonymous.double64).to_string()
                };
                (s, None)
            }
            FWP_BYTE_ARRAY16_TYPE => {
                let s = if val.Anonymous.byteArray16.is_null() {
                    "null".to_string()
                } else {
                    Ipv6Addr::from((*val.Anonymous.byteArray16).byteArray16).to_string()
                };
                (s, None)
            }
            FWP_BYTE_BLOB_TYPE => {
                if val.Anonymous.byteBlob.is_null() {
                    ("null".to_string(), None)
                } else {
                    let blob = &*val.Anonymous.byteBlob;
                    let bytes = if blob.data.is_null() || blob.size == 0 {
                        &[][..]
                    } else {
                        std::slice::from_raw_parts(blob.data, blob.size as usize)
                    };
                    if is_app_id {
                        if let Some(nt_path) = decode_utf16le_bytes(bytes) {
                            let dos_path = mapper.nt_to_dos(&nt_path);
                            if dos_path != nt_path {
                                (dos_path, Some(nt_path))
                            } else {
                                (nt_path, None)
                            }
                        } else {
                            (format_hex_preview(bytes, 24), None)
                        }
                    } else {
                        (format_hex_preview(bytes, 24), None)
                    }
                }
            }
            FWP_UNICODE_STRING_TYPE => (pwstr_to_string(val.Anonymous.unicodeString), None),
            FWP_BYTE_ARRAY6_TYPE => {
                let s = if val.Anonymous.byteArray6.is_null() {
                    "null".to_string()
                } else {
                    let b = (*val.Anonymous.byteArray6).byteArray6;
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    )
                };
                (s, None)
            }
            FWP_V4_ADDR_MASK => {
                let s = if val.Anonymous.v4AddrMask.is_null() {
                    "null".to_string()
                } else {
                    let am = &*val.Anonymous.v4AddrMask;
                    format_ipv4_mask(am.addr, am.mask)
                };
                (s, None)
            }
            FWP_V6_ADDR_MASK => {
                let s = if val.Anonymous.v6AddrMask.is_null() {
                    "null".to_string()
                } else {
                    let am = &*val.Anonymous.v6AddrMask;
                    format_ipv6_mask(am.addr, am.prefixLength)
                };
                (s, None)
            }
            FWP_RANGE_TYPE => {
                let s = if val.Anonymous.rangeValue.is_null() {
                    "null".to_string()
                } else {
                    let r = &*val.Anonymous.rangeValue;
                    format!(
                        "{}..={}",
                        format_fwp_value(&r.valueLow),
                        format_fwp_value(&r.valueHigh)
                    )
                };
                (s, None)
            }
            FWP_SID => (decode_sid_ptr(val.Anonymous.sid as *mut c_void), None),
            FWP_SECURITY_DESCRIPTOR_TYPE => ("<SECURITY_DESCRIPTOR>".to_string(), None),
            FWP_TOKEN_INFORMATION_TYPE => ("<TOKEN_INFO>".to_string(), None),
            FWP_TOKEN_ACCESS_INFORMATION_TYPE => ("<TOKEN_ACCESS_INFO>".to_string(), None),
            other => (format!("<type={}>", other), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_guids_are_unique_and_valid_v4() {
        let g1 = generate_guid();
        let g2 = generate_guid();
        assert_ne!(g1, g2);
        assert_eq!(g1.2 & 0xF000, 0x4000);
        assert_eq!(g1.3[0] & 0xC0, 0x80);
        assert_eq!(GuidKey::parse(&g1.to_string()).unwrap(), g1);
    }
}
