# WFP Manager (Rust + egui)

Ứng dụng giao diện desktop viết 100% bằng **Rust + `egui`** để **xem, so sánh và quản lý an toàn** các rule của **Windows Filtering Platform (WFP)**.

## Kiến trúc Workspace

- **`wfp-core`**: Thư viện lõi tách biệt hoàn toàn với UI:
  - **Giai đoạn 1 (Read & Decode):** Liệt kê toàn bộ WFP filters (`FwpmFilterEnum0`), callouts (`FwpmCalloutEnum0`), layers (`FwpmLayerEnum0`) và sublayers (`FwpmSubLayerEnum0` kèm `weight` sắp xếp giảm dần theo thứ tự trọng tài), kiểm tra **ACL / Security Descriptor (SDDL)** on-demand cho Filter, SubLayer và Provider (`Fwpm*GetSecurityInfoByKey0` + giải mã DACL/Owner/SDDL), phân giải tên `Layer` / `SubLayer` / `Provider` / `Callout` (kèm `callout_key`), tự động chuyển đường dẫn NT (`\device\harddiskvolume3\...` → `C:\...` qua `QueryDosDeviceW`), giải mã SID (`ConvertSidToStringSidW` + `LookupAccountSidW`), tìm kiếm/lọc/sắp xếp đa cột, xuất **JSON** & **CSV** (14 cột gồm `callout`, `callout_key`).
  - **Giai đoạn 2 (Safe CRUD):** Tạo `Provider` & `SubLayer` riêng cho ứng dụng, thêm rule chặn/cho phép theo App `.exe` (`FwpmGetAppIdFromFileName0`), IPv4/IPv6 CIDR, Port / Port Range, Giao thức (TCP/UDP/ICMP/ICMPv6), giao dịch nguyên tử (`FwpmTransactionBegin0/Commit0`), **bảo vệ tuyệt đối rule hệ thống**, và mặc định chạy ở chế độ **Dynamic Session** (đóng app là rule tạm tự biến mất).
  - **So sánh Snapshot (`diff.rs`):** So sánh **2 file JSON/CSV** (hỗ trợ cả file xuất từ `WFP Manager` — CSV 12 cột cũ lẫn 14 cột mới, JSON array lẫn `RuleSnapshot`, `wfp-list --json`) hoặc so sánh **File ↔ Live hiện tại trên máy** theo 2 chế độ **Thông minh (Filter Key + Semantic)** và **Nghiêm ngặt (Filter Key)**, phân loại `Thêm mới / Bị xóa / Thay đổi / Giống nhau`, chỉ rõ từng trường và condition khác biệt, xuất báo cáo **Markdown** & **JSON**.
- **`wfp-gui`**: Ứng dụng desktop `egui` (`eframe` + `egui_extras` + `rfd`):
  - Tự nạp font hệ thống Windows (`segoeui.ttf` / `consola.ttf`) hiển thị tiếng Việt sắc nét.
  - 5 tab: **Tất cả Rules**, **Rules của tôi**, **🔌 Callouts**, **📐 Layers/SubLayers**, và **🔍 So sánh Rules** (bảng Diff + panel chi tiết Side-by-Side A ↔ B).
  - Nhúng Windows UAC Manifest (`requireAdministrator`) vào bản `--release`.

## Build & Chạy

Mở **Developer Command Prompt for VS** (hoặc nạp `vcvars64.bat`), rồi chạy:

```powershell
# Chạy toàn bộ unit test & integration test
cargo test --workspace

# Build bản release (đã nhúng UAC manifest requireAdministrator)
cargo build --release --workspace

# Mở ứng dụng GUI
.\target\release\wfp-gui.exe
```
