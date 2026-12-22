# Quản lý phân quyền Apps Script

Bộ quản trị phân quyền tập trung (LIXIL UX/UI trong `Index.html`), quản lý Google Sheet trung tâm (`Access Control - Central`) và bộ hàm `AuthCore_*` để gắn vào mọi Web App Apps Script (cũ và mới). Chỉ chấp nhận email thuộc Workspace `@lixil.com` đã cấu hình.

## Cơ chế hoạt động (Auto-Viewer + Nâng quyền tập trung)

1. **Mặc định vào link app = quyền `viewer`:**
   - Khi một nhân viên `@lixil.com` lần đầu truy cập bất kỳ app nào đã gắn `AuthCore_*` (và app đang ở trạng thái `integrated`), `AuthCore_requireAccess` tự động:
     - Lưu email của nhân viên đó vào sheet **`Users`** (tự lấy tên gọn từ phần trước `@`, trạng thái `active`).
     - Cấp sẵn dòng quyền **`viewer`** (`active`, ghi chú `auto`) vào sheet **`Access`** và ghi `AuditLog` (`AUTO_VIEWER`).
   - Sau đó trên `admin-web`, Admin chỉ cần bấm **Đổi vai trò** (`viewer` → `editor` / `admin`), **Thu hồi** quyền app, hoặc **Khóa** tài khoản khi cần.
2. **Bảo vệ hai lớp ở Server:**
   - Nếu tài khoản đã bị **`locked`** trong `Users` hoặc bị **`revoked`** cho ứng dụng trong `Access`, `AuthCore` chặn truy cập ngay lập tức (không tự mở lại).
   - Mọi hàm nâng cao trên app con vẫn kiểm tra `editor` / `admin` ở server nên user `viewer` không thể tự nâng quyền.

## Đăng nhập trang quản trị (`admin-web`)

- **Vào thẳng bằng Mail Admin mặc định:** `khiem.nguyen@lixil.com`, `cuong2.nguyen@lixil.com`, `nghia5.vuong@lixil.com` (hoặc thêm qua Script Property `ACCESS_CONTROL_ADMIN_EMAILS`).
- **Đăng nhập dự phòng bằng Tài khoản / Mật khẩu:** mặc định khởi tạo `admin` / `lixil123@` (kiểm tra bằng SHA-256 + salt lưu trong Script Properties và cấp session token trên `CacheService` 6 giờ).

## Gắn `AuthCore_*` vào app cũ hoặc app mới

1. Trong `admin-web`, thêm ứng dụng với **mã viết tắt** (vd: `DS`, `QA`, `V2`...) ở trạng thái **`integrated`**.
2. Ở project Apps Script của app cần bảo vệ:
   - Đặt `"executeAs": "USER_DEPLOYING"` trong `appsscript.json` để app đọc/ghi được `Access Control - Central` thay mặt admin mà không cần chia sẻ Sheet trung tâm.
   - Cấu hình Script Properties: `ACCESS_CONTROL_SHEET_ID` và `ACCESS_CONTROL_WORKSPACE_DOMAIN = lixil.com`.
   - Copy khối `AUTHCORE_CONFIG` + `AuthCore_*` từ cuối `Code.gs` vào app và gọi ở đầu mỗi hàm server:

```javascript
function requireAppAccess_(role) {
  const properties = PropertiesService.getScriptProperties();
  return AuthCore_requireAccess(
    'DS',
    role,
    properties.getProperty('ACCESS_CONTROL_SHEET_ID'),
    properties.getProperty('ACCESS_CONTROL_WORKSPACE_DOMAIN') || 'lixil.com'
  );
}
```
