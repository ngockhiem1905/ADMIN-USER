const ACCESS_CONTROL = Object.freeze({
  bootstrapAdmins: Object.freeze([
    'khiem.nguyen@lixil.com',
    'cuong2.nguyen@lixil.com',
    'nghia5.vuong@lixil.com'
  ]),
  properties: Object.freeze({
    spreadsheetId: 'ACCESS_CONTROL_SHEET_ID',
    workspaceDomain: 'ACCESS_CONTROL_WORKSPACE_DOMAIN',
    admins: 'ACCESS_CONTROL_ADMIN_EMAILS',
    loginUsername: 'ADMIN_LOGIN_USERNAME',
    loginSalt: 'ADMIN_LOGIN_PASSWORD_SALT',
    loginHash: 'ADMIN_LOGIN_PASSWORD_HASH'
  }),
  defaults: Object.freeze({
    loginUsername: 'admin',
    loginPasswordSeed: 'lixil123@',
    sessionTtlSeconds: 21600
  }),
  sheets: Object.freeze({
    users: 'Users',
    apps: 'Apps',
    access: 'Access',
    audit: 'AuditLog'
  }),
  headers: Object.freeze({
    Users: ['email', 'name', 'status', 'createdAt', 'updatedAt'],
    Apps: ['appCode', 'name', 'url', 'integrationStatus', 'updatedAt'],
    Access: ['email', 'appCode', 'role', 'status', 'updatedAt', 'updatedBy'],
    AuditLog: ['timestamp', 'adminEmail', 'action', 'targetEmail', 'appCode', 'details']
  }),
  roles: Object.freeze(['viewer', 'editor', 'admin']),
  userStatuses: Object.freeze(['active', 'locked']),
  accessStatuses: Object.freeze(['active', 'revoked']),
  integrationStatuses: Object.freeze(['planned', 'integrated', 'disabled'])
});

function doGet() {
  return HtmlService.createHtmlOutputFromFile('Index')
    .setTitle('Quản lý phân quyền | LIXIL')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

function initializeAccessControl() {
  const properties = PropertiesService.getScriptProperties();
  ensureAdminCredentialSeed_();
  const admins = getAdminEmails_();
  const domain = getWorkspaceDomain_();
  admins.forEach(function(email) {
    assertWorkspaceEmail_(email, domain);
  });

  let spreadsheetId = properties.getProperty(ACCESS_CONTROL.properties.spreadsheetId);
  let spreadsheet;
  if (spreadsheetId) {
    spreadsheet = SpreadsheetApp.openById(spreadsheetId);
  } else {
    spreadsheet = SpreadsheetApp.create('Access Control - Central');
    spreadsheetId = spreadsheet.getId();
    properties.setProperty(ACCESS_CONTROL.properties.spreadsheetId, spreadsheetId);
  }

  Object.keys(ACCESS_CONTROL.headers).forEach(function(sheetName) {
    const expectedHeaders = ACCESS_CONTROL.headers[sheetName];
    let sheet = spreadsheet.getSheetByName(sheetName);
    if (!sheet) {
      sheet = spreadsheet.insertSheet(sheetName);
      sheet.getRange(1, 1, 1, expectedHeaders.length).setValues([expectedHeaders]);
      sheet.setFrozenRows(1);
      return;
    }

    const currentHeaders = sheet.getRange(1, 1, 1, expectedHeaders.length).getDisplayValues()[0];
    const isBlank = currentHeaders.every(function(value) { return !value; });
    if (isBlank) {
      sheet.getRange(1, 1, 1, expectedHeaders.length).setValues([expectedHeaders]);
      sheet.setFrozenRows(1);
      return;
    }
    if (currentHeaders.join('\u0000') !== expectedHeaders.join('\u0000')) {
      throw new Error('Header không đúng trong sheet "' + sheetName + '". Không tự động ghi đè dữ liệu.');
    }
  });

  return { spreadsheetId: spreadsheetId, url: spreadsheet.getUrl() };
}

function getAdminSessionStatus(authToken) {
  const email = normalizeEmail_(Session.getActiveUser().getEmail());
  const domain = getWorkspaceDomain_();
  const admins = getAdminEmails_();
  const isDefaultEmailAdmin = Boolean(email && isWorkspaceEmail_(email, domain) && admins.indexOf(email) >= 0);

  if (isDefaultEmailAdmin) {
    return {
      authorized: true,
      authMode: 'email',
      email: email,
      actor: email,
      defaultAdmins: admins
    };
  }

  const tokenSession = verifyAdminSessionToken_(authToken);
  if (tokenSession) {
    return {
      authorized: true,
      authMode: 'password',
      email: email || tokenSession.username,
      actor: email ? ('admin (' + email + ')') : tokenSession.username,
      defaultAdmins: admins
    };
  }

  return {
    authorized: false,
    authMode: 'none',
    email: email,
    actor: '',
    allowPasswordLogin: true,
    defaultAdmins: admins,
    reason: email
      ? 'Email "' + email + '" chưa thuộc danh sách Admin mặc định. Hãy đăng nhập bằng tài khoản admin.'
      : 'Không đọc được email trình duyệt. Hãy đăng nhập bằng tài khoản admin.'
  };
}

function loginAdminWithCredentials(username, password) {
  ensureAdminCredentialSeed_();
  const properties = PropertiesService.getScriptProperties();
  const expectedUsername = String(properties.getProperty(ACCESS_CONTROL.properties.loginUsername) || ACCESS_CONTROL.defaults.loginUsername).trim().toLowerCase();
  const salt = String(properties.getProperty(ACCESS_CONTROL.properties.loginSalt) || '');
  const expectedHash = String(properties.getProperty(ACCESS_CONTROL.properties.loginHash) || '');

  const inputUser = String(username || '').trim().toLowerCase();
  const inputPass = String(password || '');
  const candidateHash = hashAdminPassword_(salt, inputPass);

  if (!inputUser || !inputPass || !constantTimeEqual_(inputUser, expectedUsername) || !constantTimeEqual_(candidateHash, expectedHash)) {
    throw new Error('Sai tài khoản hoặc mật khẩu quản trị.');
  }

  const email = normalizeEmail_(Session.getActiveUser().getEmail());
  if (email) {
    assertWorkspaceEmail_(email, getWorkspaceDomain_());
  }

  const token = Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, '').slice(0, 16);
  const sessionPayload = {
    username: expectedUsername,
    email: email,
    createdAt: Date.now()
  };
  CacheService.getScriptCache().put(
    getAdminSessionCacheKey_(token),
    JSON.stringify(sessionPayload),
    ACCESS_CONTROL.defaults.sessionTtlSeconds
  );

  try {
    const spreadsheet = getAccessSpreadsheet_();
    appendAudit_(spreadsheet, email ? ('admin (' + email + ')') : expectedUsername, 'ADMIN_LOGIN', '', '', 'Đăng nhập bằng tài khoản admin');
  } catch (error) {
    Logger.log('Không ghi được AuditLog đăng nhập admin: ' + error.message);
  }

  return {
    ok: true,
    authToken: token,
    dashboard: getDashboardData(token)
  };
}

function logoutAdminSession(authToken) {
  const token = String(authToken || '').trim();
  if (token) {
    CacheService.getScriptCache().remove(getAdminSessionCacheKey_(token));
  }
  return { ok: true };
}

function getDashboardData(authToken) {
  const auth = assertAdmin_(authToken);
  const spreadsheet = getAccessSpreadsheet_();
  const users = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.users);
  const apps = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.apps);
  const access = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.access);
  const audit = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.audit).slice(-500).reverse();
  return {
    currentAdmin: auth.actor,
    authMode: auth.authMode,
    email: auth.email,
    defaultAdmins: getAdminEmails_(),
    spreadsheetUrl: spreadsheet.getUrl(),
    users: users,
    apps: apps,
    access: access,
    audit: audit
  };
}

function addUser(email, name, authToken) {
  const auth = assertAdmin_(authToken);
  const normalizedEmail = normalizeEmail_(email);
  const inputName = String(name || '').trim();
  assertWorkspaceEmail_(normalizedEmail, getWorkspaceDomain_());

  return withScriptLock_(function() {
    const spreadsheet = getAccessSpreadsheet_();
    const sheet = getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.users);
    const rows = sheet.getDataRange().getValues();
    const now = new Date();
    let found = false;
    let savedName = inputName || deriveDisplayNameFromEmail_(normalizedEmail);
    for (let i = 1; i < rows.length; i++) {
      if (normalizeEmail_(rows[i][0]) === normalizedEmail) {
        const existingName = String(rows[i][1] || '').trim();
        savedName = inputName || existingName || deriveDisplayNameFromEmail_(normalizedEmail);
        rows[i][1] = savedName;
        rows[i][2] = 'active';
        rows[i][4] = now;
        found = true;
        break;
      }
    }
    if (found) {
      sheet.getRange(1, 1, rows.length, rows[0].length).setValues(rows);
    } else {
      sheet.appendRow([normalizedEmail, savedName, 'active', now, now]);
    }
    appendAudit_(spreadsheet, auth.actor, found ? 'UPDATE_USER' : 'ADD_USER', normalizedEmail, '', savedName);
    return getDashboardData(authToken);
  });
}

function setUserStatus(email, status, authToken) {
  const auth = assertAdmin_(authToken);
  const normalizedEmail = normalizeEmail_(email);
  if (ACCESS_CONTROL.userStatuses.indexOf(status) < 0) throw new Error('Trạng thái người dùng không hợp lệ.');

  return withScriptLock_(function() {
    const spreadsheet = getAccessSpreadsheet_();
    const sheet = getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.users);
    const rows = sheet.getDataRange().getValues();
    const index = findRowIndex_(rows, 0, normalizedEmail);
    if (index < 1) throw new Error('Không tìm thấy người dùng.');
    rows[index][2] = status;
    rows[index][4] = new Date();
    sheet.getRange(1, 1, rows.length, rows[0].length).setValues(rows);
    appendAudit_(spreadsheet, auth.actor, status === 'locked' ? 'LOCK_USER' : 'UNLOCK_USER', normalizedEmail, '', '');
    return getDashboardData(authToken);
  });
}

function saveApp(appCode, name, url, integrationStatus, authToken) {
  const auth = assertAdmin_(authToken);
  const normalizedCode = normalizeAppCode_(appCode);
  const normalizedName = String(name || '').trim() || normalizedCode;
  const normalizedUrl = String(url || '').trim();
  if (normalizedUrl && !/^https:\/\/\S+$/i.test(normalizedUrl)) throw new Error('URL ứng dụng phải bắt đầu bằng https://.');
  if (ACCESS_CONTROL.integrationStatuses.indexOf(integrationStatus) < 0) {
    throw new Error('Trạng thái tích hợp không hợp lệ.');
  }

  return withScriptLock_(function() {
    const spreadsheet = getAccessSpreadsheet_();
    const sheet = getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.apps);
    const rows = sheet.getDataRange().getValues();
    const index = findRowIndex_(rows, 0, normalizedCode);
    const now = new Date();
    const record = [normalizedCode, normalizedName, normalizedUrl, integrationStatus, now];
    if (index < 1) {
      sheet.appendRow(record);
    } else {
      sheet.getRange(index + 1, 1, 1, record.length).setValues([record]);
    }
    appendAudit_(spreadsheet, auth.actor, index < 1 ? 'ADD_APP' : 'UPDATE_APP', '', normalizedCode, normalizedName + ' [' + integrationStatus + ']');
    return getDashboardData(authToken);
  });
}

function grantAccess(email, appCode, role, authToken) {
  const auth = assertAdmin_(authToken);
  const normalizedEmail = normalizeEmail_(email);
  const normalizedCode = normalizeAppCode_(appCode);
  if (ACCESS_CONTROL.roles.indexOf(role) < 0) throw new Error('Vai trò không hợp lệ.');

  return withScriptLock_(function() {
    const spreadsheet = getAccessSpreadsheet_();
    const users = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.users);
    const apps = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.apps);
    if (!users.some(function(user) { return normalizeEmail_(user.email) === normalizedEmail; })) {
      throw new Error('Hãy thêm người dùng trước khi cấp quyền.');
    }
    if (!apps.some(function(app) {
      return normalizeAppCode_(app.appCode) === normalizedCode && app.integrationStatus !== 'disabled';
    })) {
      throw new Error('Không tìm thấy ứng dụng đang hoạt động.');
    }

    const sheet = getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.access);
    const rows = sheet.getDataRange().getValues();
    let index = -1;
    for (let i = 1; i < rows.length; i++) {
      if (normalizeEmail_(rows[i][0]) === normalizedEmail && normalizeAppCode_(rows[i][1]) === normalizedCode) {
        index = i;
        break;
      }
    }
    const now = new Date();
    const record = [normalizedEmail, normalizedCode, role, 'active', now, auth.actor];
    if (index < 0) {
      sheet.appendRow(record);
    } else {
      sheet.getRange(index + 1, 1, 1, record.length).setValues([record]);
    }
    appendAudit_(spreadsheet, auth.actor, 'GRANT_ACCESS', normalizedEmail, normalizedCode, role);
    return getDashboardData(authToken);
  });
}

function revokeAccess(email, appCode, authToken) {
  const auth = assertAdmin_(authToken);
  const normalizedEmail = normalizeEmail_(email);
  const normalizedCode = normalizeAppCode_(appCode);

  return withScriptLock_(function() {
    const spreadsheet = getAccessSpreadsheet_();
    const sheet = getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.access);
    const rows = sheet.getDataRange().getValues();
    let changed = false;
    for (let i = 1; i < rows.length; i++) {
      if (normalizeEmail_(rows[i][0]) === normalizedEmail && normalizeAppCode_(rows[i][1]) === normalizedCode) {
        rows[i][3] = 'revoked';
        rows[i][4] = new Date();
        rows[i][5] = auth.actor;
        changed = true;
      }
    }
    if (!changed) throw new Error('Không tìm thấy quyền để thu hồi.');
    sheet.getRange(1, 1, rows.length, rows[0].length).setValues(rows);
    appendAudit_(spreadsheet, auth.actor, 'REVOKE_ACCESS', normalizedEmail, normalizedCode, '');
    return getDashboardData(authToken);
  });
}

function getAuditLog(authToken) {
  assertAdmin_(authToken);
  const spreadsheet = getAccessSpreadsheet_();
  const rows = readObjects_(spreadsheet, ACCESS_CONTROL.sheets.audit);
  return rows.slice(-500).reverse();
}

function ensureAdminCredentialSeed_() {
  const properties = PropertiesService.getScriptProperties();
  if (!properties.getProperty(ACCESS_CONTROL.properties.loginUsername)) {
    properties.setProperty(ACCESS_CONTROL.properties.loginUsername, ACCESS_CONTROL.defaults.loginUsername);
  }
  let salt = properties.getProperty(ACCESS_CONTROL.properties.loginSalt);
  let hash = properties.getProperty(ACCESS_CONTROL.properties.loginHash);
  if (!salt || !hash) {
    salt = Utilities.getUuid().replace(/-/g, '');
    hash = hashAdminPassword_(salt, ACCESS_CONTROL.defaults.loginPasswordSeed);
    properties.setProperty(ACCESS_CONTROL.properties.loginSalt, salt);
    properties.setProperty(ACCESS_CONTROL.properties.loginHash, hash);
  }
}

function hashAdminPassword_(salt, password) {
  const digest = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(salt || '') + ':' + String(password || ''),
    Utilities.Charset.UTF_8
  );
  return digest.map(function(byte) {
    const val = byte < 0 ? byte + 256 : byte;
    return ('0' + val.toString(16)).slice(-2);
  }).join('');
}

function constantTimeEqual_(left, right) {
  const a = String(left || '');
  const b = String(right || '');
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function getAdminSessionCacheKey_(token) {
  return 'admin_session_v1_' + String(token || '').trim();
}

function verifyAdminSessionToken_(authToken) {
  const token = String(authToken || '').trim();
  if (!token || token.length < 24) return null;
  const cached = CacheService.getScriptCache().get(getAdminSessionCacheKey_(token));
  if (!cached) return null;
  try {
    return JSON.parse(cached);
  } catch (error) {
    return null;
  }
}

function deriveDisplayNameFromEmail_(email) {
  const local = String(email || '').split('@')[0].trim();
  return local || String(email || '').trim();
}

function assertAdmin_(authToken) {
  const email = normalizeEmail_(Session.getActiveUser().getEmail());
  const domain = getWorkspaceDomain_();
  const admins = getAdminEmails_();

  if (email && isWorkspaceEmail_(email, domain) && admins.indexOf(email) >= 0) {
    return { actor: email, authMode: 'email', email: email };
  }

  const tokenSession = verifyAdminSessionToken_(authToken);
  if (tokenSession) {
    if (email) assertWorkspaceEmail_(email, domain);
    return {
      actor: email ? ('admin (' + email + ')') : (tokenSession.username || 'admin'),
      authMode: 'password',
      email: email || tokenSession.username || 'admin'
    };
  }

  if (!email) {
    throw new Error('Không xác định được email người dùng. Hãy đăng nhập bằng tài khoản admin.');
  }
  assertWorkspaceEmail_(email, domain);
  throw new Error('Tài khoản "' + email + '" không nằm trong danh sách Admin mặc định. Hãy đăng nhập bằng tài khoản admin.');
}

function getAccessSpreadsheet_() {
  const id = PropertiesService.getScriptProperties().getProperty(ACCESS_CONTROL.properties.spreadsheetId);
  if (!id) throw new Error('Chưa khởi tạo sheet trung tâm. Chạy initializeAccessControl() trước.');
  return SpreadsheetApp.openById(id);
}

function getWorkspaceDomain_() {
  const properties = PropertiesService.getScriptProperties();
  const admins = getAdminEmails_();
  let domain = normalizeDomain_(properties.getProperty(ACCESS_CONTROL.properties.workspaceDomain));

  if (!domain) {
    if (!admins.length) {
      throw new Error('Hãy cấu hình ACCESS_CONTROL_WORKSPACE_DOMAIN hoặc ACCESS_CONTROL_ADMIN_EMAILS.');
    }
    const adminDomains = admins.map(function(email) {
      const parts = email.split('@');
      if (parts.length !== 2 || !parts[0] || !parts[1]) {
        throw new Error('Email trong ACCESS_CONTROL_ADMIN_EMAILS không hợp lệ.');
      }
      return normalizeDomain_(parts[1]);
    });
    const uniqueDomains = Array.from(new Set(adminDomains));
    if (uniqueDomains.length !== 1) {
      throw new Error('Các email admin phải cùng một Workspace domain.');
    }
    domain = uniqueDomains[0];
  }

  admins.forEach(function(email) {
    assertWorkspaceEmail_(email, domain);
  });
  return domain;
}

function getAdminEmails_() {
  const configuredAdmins = parseAdminEmails_(PropertiesService.getScriptProperties()
    .getProperty(ACCESS_CONTROL.properties.admins));
  return Array.from(new Set(ACCESS_CONTROL.bootstrapAdmins.concat(configuredAdmins)));
}

function isWorkspaceEmail_(email, domain) {
  const parts = String(email || '').split('@');
  return Boolean(domain && parts.length === 2 && parts[0] && parts[1] === domain);
}

function assertWorkspaceEmail_(email, domain) {
  if (!isWorkspaceEmail_(email, domain)) {
    throw new Error('Chỉ chấp nhận tài khoản thuộc Google Workspace đã cấu hình.');
  }
}

function readObjects_(spreadsheet, sheetName) {
  const sheet = getRequiredSheet_(spreadsheet, sheetName);
  const values = sheet.getDataRange().getValues();
  if (values.length < 2) return [];
  const headers = values[0].map(String);
  return values.slice(1).filter(function(row) {
    return row.some(function(value) { return value !== '' && value !== null; });
  }).map(function(row) {
    const item = {};
    headers.forEach(function(header, index) {
      const value = row[index];
      item[header] = value instanceof Date ? value.toISOString() : value;
    });
    return item;
  });
}

function getRequiredSheet_(spreadsheet, sheetName) {
  const sheet = spreadsheet.getSheetByName(sheetName);
  if (!sheet) throw new Error('Thiếu sheet "' + sheetName + '". Chạy initializeAccessControl().');
  return sheet;
}

function appendAudit_(spreadsheet, adminEmail, action, targetEmail, appCode, details) {
  getRequiredSheet_(spreadsheet, ACCESS_CONTROL.sheets.audit)
    .appendRow([new Date(), adminEmail, action, targetEmail, appCode, details]);
}

function findRowIndex_(rows, columnIndex, value) {
  const expected = String(value || '').trim().toLowerCase();
  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][columnIndex]).trim().toLowerCase() === expected) return i;
  }
  return -1;
}

function normalizeEmail_(email) {
  return String(email || '').trim().toLowerCase();
}

function normalizeDomain_(domain) {
  return String(domain || '').trim().toLowerCase().replace(/^@/, '');
}

function parseAdminEmails_(value) {
  return String(value || '').split(',').map(normalizeEmail_).filter(Boolean);
}

function normalizeAppCode_(appCode) {
  const value = String(appCode || '').trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{1,49}$/.test(value)) {
    throw new Error('Mã ứng dụng viết tắt gồm 2–50 ký tự chữ, số hoặc "_" (bắt đầu bằng chữ cái, vd: DS).');
  }
  return value;
}

function withScriptLock_(callback) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) throw new Error('Hệ thống đang bận, vui lòng thử lại.');
  try {
    return callback();
  } finally {
    lock.releaseLock();
  }
}

const AUTHCORE_CONFIG = Object.freeze({
  usersSheet: 'Users',
  appsSheet: 'Apps',
  accessSheet: 'Access',
  auditSheet: 'AuditLog',
  roleLevels: Object.freeze({ viewer: 1, editor: 2, admin: 3 })
});

function AuthCore_requireAccess(appCode, requiredRole, spreadsheetId, workspaceDomain) {
  const email = AuthCore_getCurrentUserEmail(workspaceDomain);
  const code = String(appCode || '').trim().toUpperCase();
  const roleNeeded = String(requiredRole || 'viewer').trim().toLowerCase();
  if (!/^[A-Z][A-Z0-9_]{1,49}$/.test(code)) throw new Error('AuthCore: app code không hợp lệ.');
  if (!Object.prototype.hasOwnProperty.call(AUTHCORE_CONFIG.roleLevels, roleNeeded)) {
    throw new Error('AuthCore: vai trò yêu cầu không hợp lệ.');
  }

  const id = String(spreadsheetId || '').trim();
  if (!id) throw new Error('AuthCore: chưa cấu hình ACCESS_CONTROL_SHEET_ID.');
  const spreadsheet = SpreadsheetApp.openById(id);

  const app = AuthCore_findRecord_(spreadsheet, AUTHCORE_CONFIG.appsSheet, 0, code);
  if (!app) {
    throw new Error('AuthCore: không tìm thấy mã ứng dụng "' + code + '" trong sheet Apps.');
  }
  const appStatus = String(app[3] || '').trim().toLowerCase();
  if (appStatus !== 'integrated') {
    throw new Error('AuthCore: ứng dụng "' + code + '" đang ở trạng thái "' + (appStatus || 'trống') + '", cần "integrated".');
  }

  let user = AuthCore_findRecord_(spreadsheet, AUTHCORE_CONFIG.usersSheet, 0, email);
  if (user && String(user[2] || '').trim().toLowerCase() !== 'active') {
    throw new Error('AuthCore: tài khoản đã bị khóa.');
  }

  const accessSheet = AuthCore_getSheet_(spreadsheet, AUTHCORE_CONFIG.accessSheet);
  let rows = accessSheet.getDataRange().getValues();
  let grantedRole = '';
  let foundRevoked = false;
  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][0]).trim().toLowerCase() === email &&
        String(rows[i][1]).trim().toUpperCase() === code) {
      const rowStatus = String(rows[i][3] || '').trim().toLowerCase();
      if (rowStatus === 'active') {
        grantedRole = String(rows[i][2] || '').trim().toLowerCase();
        break;
      }
      if (rowStatus === 'revoked') {
        foundRevoked = true;
      }
    }
  }

  if (!user || (!grantedRole && !foundRevoked)) {
    const lock = LockService.getScriptLock();
    if (!lock.tryLock(5000)) {
      throw new Error('AuthCore: hệ thống đang bận đồng bộ quyền, vui lòng thử lại.');
    }
    try {
      const now = new Date();
      user = AuthCore_findRecord_(spreadsheet, AUTHCORE_CONFIG.usersSheet, 0, email);
      if (user) {
        if (String(user[2] || '').trim().toLowerCase() !== 'active') {
          throw new Error('AuthCore: tài khoản đã bị khóa.');
        }
      } else {
        const usersSheet = AuthCore_getSheet_(spreadsheet, AUTHCORE_CONFIG.usersSheet);
        const defaultName = AuthCore_defaultNameFromEmail_(email);
        usersSheet.appendRow([email, defaultName, 'active', now, now]);
        AuthCore_tryAppendAudit_(spreadsheet, 'system', 'AUTO_ADD_USER', email, code, defaultName);
      }

      rows = accessSheet.getDataRange().getValues();
      grantedRole = '';
      foundRevoked = false;
      for (let i = 1; i < rows.length; i++) {
        if (String(rows[i][0]).trim().toLowerCase() === email &&
            String(rows[i][1]).trim().toUpperCase() === code) {
          const rowStatus = String(rows[i][3] || '').trim().toLowerCase();
          if (rowStatus === 'active') {
            grantedRole = String(rows[i][2] || '').trim().toLowerCase();
            break;
          }
          if (rowStatus === 'revoked') {
            foundRevoked = true;
          }
        }
      }

      if (!grantedRole && !foundRevoked) {
        accessSheet.appendRow([email, code, 'viewer', 'active', now, 'auto']);
        grantedRole = 'viewer';
        AuthCore_tryAppendAudit_(spreadsheet, 'system', 'AUTO_VIEWER', email, code, 'Tự cấp viewer mặc định');
      }
    } finally {
      lock.releaseLock();
    }
  }

  if (foundRevoked && !grantedRole) {
    throw new Error('AuthCore: quyền truy cập ứng dụng đã bị thu hồi.');
  }

  const grantedLevel = AUTHCORE_CONFIG.roleLevels[grantedRole];
  if (!grantedLevel || grantedLevel < AUTHCORE_CONFIG.roleLevels[roleNeeded]) {
    throw new Error('AuthCore: không có quyền thực hiện chức năng này.');
  }

  return Object.freeze({ email: email, appCode: code, role: grantedRole });
}

function AuthCore_defaultNameFromEmail_(email) {
  const local = String(email || '').split('@')[0].trim();
  return local || String(email || '').trim();
}

function AuthCore_tryAppendAudit_(spreadsheet, actor, action, targetEmail, appCode, details) {
  try {
    const auditSheet = spreadsheet.getSheetByName(AUTHCORE_CONFIG.auditSheet);
    if (auditSheet) {
      auditSheet.appendRow([new Date(), actor, action, targetEmail, appCode, details]);
    }
  } catch (error) {
    Logger.log('AuthCore: không ghi được AuditLog: ' + error.message);
  }
}

function AuthCore_getCurrentUserEmail(workspaceDomain) {
  const email = String(Session.getActiveUser().getEmail() || '').trim().toLowerCase();
  if (!email) throw new Error('AuthCore: không xác định được email người dùng. Từ chối truy cập.');
  const domain = String(workspaceDomain || '').trim().toLowerCase().replace(/^@/, '');
  if (!domain) throw new Error('AuthCore: chưa cấu hình ACCESS_CONTROL_WORKSPACE_DOMAIN.');
  if (email.split('@')[1] !== domain) throw new Error('AuthCore: tài khoản ngoài Workspace bị từ chối.');
  return email;
}

function AuthCore_getSheet_(spreadsheet, sheetName) {
  const sheet = spreadsheet.getSheetByName(sheetName);
  if (!sheet) throw new Error('AuthCore: không tìm thấy sheet "' + sheetName + '".');
  return sheet;
}

function AuthCore_findRecord_(spreadsheet, sheetName, keyColumn, key) {
  const rows = AuthCore_getSheet_(spreadsheet, sheetName).getDataRange().getValues();
  const expected = keyColumn === 0 ? String(key).trim().toLowerCase() : String(key).trim().toUpperCase();
  for (let i = 1; i < rows.length; i++) {
    const value = keyColumn === 0
      ? String(rows[i][keyColumn]).trim().toLowerCase()
      : String(rows[i][keyColumn]).trim().toUpperCase();
    if (value === expected) return rows[i];
  }
  return null;
}
