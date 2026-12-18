/**
 * Authentication, Student Registration, Role Lookup & Route Guards
 */

import { apiRequest, clearStoredToken, getStoredToken, setStoredToken } from "./cloud-api.js";
import { AUTHORITY_ROLES, showToast } from "./utils.js";

function dashboardPathForRole(role) {
    if (role === "Admin") return "admin-dashboard.html";
    if (AUTHORITY_ROLES.includes(role)) return "authority-dashboard.html";
    return "dashboard.html";
}

export async function registerStudent({ name, email, department, phone, password }) {
    const data = await apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({ name, email, department, phone, password })
    });
    if (data && data.token) {
        setStoredToken(data.token, true);
    }
    return data;
}

export async function loginUser(email, password, rememberMe = true) {
    const data = await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password, rememberMe })
    });
    if (data && data.token) {
        setStoredToken(data.token, rememberMe);
    }
    return data;
}

export async function logoutUser() {
    clearStoredToken();
}

export async function requestPasswordReset(email, newPassword = null) {
    return apiRequest("/api/auth/reset-password", {
        method: "POST",
        body: JSON.stringify({
            email,
            ...(newPassword ? { newPassword, resetDemoConfirm: true } : {})
        })
    });
}

export async function getCurrentSession() {
    const token = getStoredToken();
    if (!token) return null;
    try {
        return await apiRequest("/api/auth/me", { method: "GET" });
    } catch {
        clearStoredToken();
        return null;
    }
}

/**
 * Universal Route Guard used across login, signup, student, authority, and admin pages.
 */
export async function requireAuth({ allowedRoles = null, redirectIfAuthenticated = false } = {}) {
    const session = await getCurrentSession();

    if (redirectIfAuthenticated) {
        if (session && session.profile) {
            window.location.replace(dashboardPathForRole(session.profile.role));
        }
        return session;
    }

    if (!session || !session.user || !session.profile) {
        const isAuthorityOnly = Array.isArray(allowedRoles) && !allowedRoles.includes("student");
        window.location.replace(isAuthorityOnly ? "authority-login.html" : "index.html");
        return null;
    }

    if (Array.isArray(allowedRoles) && !allowedRoles.includes(session.profile.role)) {
        showToast("Access denied for your account role. Redirecting...", "error");
        const target = dashboardPathForRole(session.profile.role);
        setTimeout(() => window.location.replace(target), 300);
        return null;
    }

    return session;
}
