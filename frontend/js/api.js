const LOCAL_API_BASE = "http://127.0.0.1:8001";

function getDefaultApiBase() {
  if (typeof window === "undefined") return LOCAL_API_BASE;
  const { protocol, hostname, port } = window.location;
  // Standalone local dev server (node frontend/serve.mjs on :5600) or file:// preview
  if (protocol === "file:" || ((hostname === "localhost" || hostname === "127.0.0.1") && port === "5600")) {
    return LOCAL_API_BASE;
  }
  // Deployed on Vercel or running locally via `vercel dev` (same-origin rewrites)
  return "";
}

function getApiBase() {
  return localStorage.getItem("cg_api_base") || getDefaultApiBase();
}

function getToken() {
  return localStorage.getItem("cg_token");
}

function getCurrentUser() {
  try {
    return JSON.parse(localStorage.getItem("cg_user") || "null");
  } catch {
    return null;
  }
}

function isOnLoginPage() {
  const file = window.location.pathname.split("/").pop() || "";
  return file === "login.html";
}

function setSession(token, user) {
  localStorage.setItem("cg_token", token);
  localStorage.setItem("cg_user", JSON.stringify(user));
}

function clearSession() {
  localStorage.removeItem("cg_token");
  localStorage.removeItem("cg_user");
}

function redirectToLogin(reason = "") {
  const currentFile = window.location.pathname.split("/").pop() || "";
  const params = new URLSearchParams();
  if (reason) params.set("reason", reason);
  if (currentFile && currentFile !== "login.html" && currentFile !== "index.html") {
    params.set("next", currentFile);
  }
  const query = params.toString();
  window.location.replace(`login.html${query ? `?${query}` : ""}`);
}

function requireAuth() {
  if (!getToken() || !getCurrentUser()) {
    clearSession();
    if (!isOnLoginPage()) {
      redirectToLogin();
    }
    return false;
  }
  return true;
}

async function logoutUser() {
  const token = getToken();
  try {
    if (token) {
      await fetch(`${getApiBase()}/api/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
    }
  } catch {
    // Proceed with local sign-out even if backend is unreachable
  } finally {
    clearSession();
    window.location.replace("login.html?reason=logged_out");
  }
}

async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  let response;
  try {
    response = await fetch(`${getApiBase()}${path}`, {
      ...options,
      headers,
    });
  } catch (err) {
    const target = getApiBase() || window.location.origin;
    throw new Error(
      `Cannot reach backend API at ${target}. Ensure FastAPI is running.`
    );
  }

  const data = await response.json().catch(() => ({}));

  if (response.status === 401) {
    const isAuthAttempt = path.startsWith("/api/auth/login");
    if (!isAuthAttempt) {
      clearSession();
      if (!isOnLoginPage()) {
        redirectToLogin("expired");
      }
    }
    throw new Error(data.detail || "Invalid credentials or session expired.");
  }

  if (response.status === 204) {
    return null;
  }

  if (!response.ok) {
    throw new Error(data.detail || `Request failed (${response.status})`);
  }
  return data;
}

async function downloadReportFile(reportId, fallbackName) {
  const token = getToken();
  const response = await fetch(`${getApiBase()}/api/reports/${reportId}/download`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (response.status === 401) {
    clearSession();
    if (!isOnLoginPage()) {
      redirectToLogin("expired");
    }
    throw new Error("Session expired. Please sign in again.");
  }
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to download report");
  }
  const blob = await response.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDate(iso) {
  if (!iso) return "-";
  return new Date(iso).toLocaleString();
}
