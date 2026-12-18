/**
 * Unified Cloud API Client
 * Supports:
 * - Local Node.js AWS-parity REST API (/api/*)
 * - Deployed AWS API Gateway + Lambda backend
 * - Automatic browser localStorage fallback for static previews
 */

import { resolveBackendMode } from "./aws-config.js";
import { AUTHORITY_ROLES, CATEGORY_AUTHORITY_MAP, ESCALATION_CHAIN } from "./utils.js";

const TOKEN_KEY = "wcc_auth_token";
const DEMO_DB_KEY = "wcc_demo_db_v1";

export function getStoredToken() {
    return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY) || null;
}

export function setStoredToken(token, rememberMe = true) {
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    if (!token) return;
    if (rememberMe) {
        localStorage.setItem(TOKEN_KEY, token);
    } else {
        sessionStorage.setItem(TOKEN_KEY, token);
    }
}

export function clearStoredToken() {
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
}

// ---------------------------------------------------------------------------
// Browser-Demo Fallback Store (activates only if no API server is reachable)
// ---------------------------------------------------------------------------
const DEMO_AUTHORITIES = [
    { uid: "auth_tg", role: "TG", name: "Prof. Rajesh Sharma (TG)", email: "tg@oct.ac.in", department: "Computer Science", phone: "9876543210" },
    { uid: "auth_warden", role: "Warden", name: "Mr. Suresh Verma (Warden)", email: "warden@oct.ac.in", department: "Hostel Administration", phone: "9876543211" },
    { uid: "auth_hod", role: "HOD", name: "Dr. Ananya Sen (HOD)", email: "hod@oct.ac.in", department: "Engineering Department", phone: "9876543212" },
    { uid: "auth_dean", role: "Dean", name: "Dr. Arvind Patel (Dean)", email: "dean@oct.ac.in", department: "Student Affairs", phone: "9876543213" },
    { uid: "auth_director", role: "Director", name: "Dr. K. L. Mehta (Director)", email: "director@oct.ac.in", department: "Office of the Director", phone: "9876543214" },
    { uid: "auth_admin", role: "Admin", name: "System Administrator", email: "admin@oct.ac.in", department: "IT & Administration", phone: "9876543215" }
];

function demoHash(password) {
    // Browser demo fallback only (real server uses scrypt + random salt)
    let h = 0;
    const s = `wcc_demo:${password}`;
    for (let i = 0; i < s.length; i++) {
        h = ((h << 5) - h + s.charCodeAt(i)) | 0;
    }
    return String(h);
}

function loadDemoDb() {
    let db;
    try {
        db = JSON.parse(localStorage.getItem(DEMO_DB_KEY) || "null");
    } catch {
        db = null;
    }
    if (!db || typeof db !== "object") {
        db = { users: [], complaints: [], notifications: [], counters: {} };
    }
    // Ensure demo authorities exist
    const nowIso = new Date().toISOString();
    let changed = false;
    for (const auth of DEMO_AUTHORITIES) {
        if (!db.users.some((u) => u.email === auth.email)) {
            db.users.push({
                ...auth,
                passwordHash: demoHash("Oct@12345"),
                createdAt: nowIso,
                updatedAt: nowIso
            });
            changed = true;
        }
    }
    if (changed) saveDemoDb(db);
    return db;
}

function saveDemoDb(db) {
    localStorage.setItem(DEMO_DB_KEY, JSON.stringify(db));
}

function getDemoSessionUser(db) {
    const token = getStoredToken();
    if (!token || !token.startsWith("demo:")) return null;
    const uid = token.slice(5);
    return db.users.find((u) => u.uid === uid) || null;
}

function stripHash(user) {
    if (!user) return null;
    const { passwordHash, ...safe } = user;
    return safe;
}

async function handleDemoRequest(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const body = options.body ? JSON.parse(options.body) : {};
    const db = loadDemoDb();
    const nowIso = new Date().toISOString();

    if (path === "/api/health" && method === "GET") {
        return { ok: true, mode: "browser-demo" };
    }

    if (path === "/api/seed" && method === "POST") {
        return {
            ok: true,
            logs: DEMO_AUTHORITIES.map((a) => `✓ Provisioned ${a.role}: ${a.email}`)
        };
    }

    if (path === "/api/auth/register" && method === "POST") {
        const name = String(body.name || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const department = String(body.department || "").trim();
        const phone = String(body.phone || "").trim();
        const password = String(body.password || "");

        if (!name || !email || !department || !password) {
            throw Object.assign(new Error("Please fill in all required fields."), { code: "auth/missing-fields" });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            throw Object.assign(new Error("Please enter a valid email address."), { code: "auth/invalid-email" });
        }
        if (password.length < 8) {
            throw Object.assign(new Error("Password must be at least 8 characters long."), { code: "auth/weak-password" });
        }
        if (db.users.some((u) => u.email === email)) {
            throw Object.assign(new Error("An account with this email already exists. Please log in."), { code: "auth/email-already-in-use" });
        }

        const uid = `stu_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
        const newUser = {
            uid,
            name,
            email,
            department,
            phone,
            role: "student",
            passwordHash: demoHash(password),
            createdAt: nowIso,
            updatedAt: nowIso
        };
        db.users.push(newUser);
        db.notifications.push({
            firestoreId: `notif_${Date.now()}`,
            toUid: uid,
            title: "Welcome to Winter Campus Care",
            message: `Your student account for ${department} is active.`,
            read: false,
            createdAt: nowIso
        });
        saveDemoDb(db);
        const token = `demo:${uid}`;
        return { token, user: { uid, email }, profile: stripHash(newUser) };
    }

    if (path === "/api/auth/login" && method === "POST") {
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const user = db.users.find((u) => u.email === email);
        if (!user || user.passwordHash !== demoHash(password)) {
            throw Object.assign(new Error("Invalid email or password. Please verify your credentials."), { code: "auth/invalid-credential" });
        }
        return { token: `demo:${user.uid}`, user: { uid: user.uid, email: user.email }, profile: stripHash(user) };
    }

    if (path === "/api/auth/reset-password" && method === "POST") {
        const email = String(body.email || "").trim().toLowerCase();
        const user = db.users.find((u) => u.email === email);
        if (user && body.newPassword && body.resetDemoConfirm === true) {
            user.passwordHash = demoHash(String(body.newPassword));
            saveDemoDb(db);
            return { ok: true, updated: true, message: "Password updated successfully." };
        }
        return { ok: true, updated: false, message: "Password reset request processed." };
    }

    const me = getDemoSessionUser(db);
    if (!me) {
        throw Object.assign(new Error("Authentication required."), { code: "auth/unauthorized", status: 401 });
    }

    if (path === "/api/auth/me" && method === "GET") {
        return { user: { uid: me.uid, email: me.email }, profile: stripHash(me) };
    }

    if (path === "/api/users" && method === "GET") {
        if (me.role !== "Admin") throw new Error("Forbidden");
        return { users: db.users.map(stripHash) };
    }

    if (path === "/api/complaints" && method === "GET") {
        // Auto-escalate check
        const cutoff = Date.now() - 24 * 60 * 60 * 1000;
        let escalatedCount = 0;
        db.complaints.forEach((c) => {
            if (["Pending", "Forwarded", "Reopened"].includes(c.status) && new Date(c.createdAt).getTime() <= cutoff) {
                const next = ESCALATION_CHAIN[c.currentAssignee];
                if (next) {
                    const prev = c.currentAssignee;
                    c.currentAssignee = next;
                    c.status = "Escalated";
                    c.updatedAt = nowIso;
                    c.history.push({ action: "Auto-Escalated", byRole: "SLA Engine", comment: `Pending > 24h with ${prev}. Escalated to ${next}.`, timestamp: nowIso });
                    escalatedCount++;
                }
            }
        });
        if (escalatedCount) saveDemoDb(db);

        let list = db.complaints;
        if (me.role === "student") list = list.filter((c) => c.studentUid === me.uid);
        else if (me.role !== "Admin") list = list.filter((c) => c.currentAssignee === me.role);
        return {
            complaints: [...list].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)),
            escalatedCount
        };
    }

    if (path === "/api/complaints" && method === "POST") {
        const year = String(new Date().getFullYear());
        const key = `complaints_${year}`;
        db.counters[key] = (db.counters[key] || 0) + 1;
        const code = `CMP-${year}-${String(db.counters[key]).padStart(4, "0")}`;
        const authority = CATEGORY_AUTHORITY_MAP[body.category] || "Admin";
        const firestoreId = `cmp_${Date.now().toString(36)}`;
        const c = {
            firestoreId,
            id: code,
            studentUid: me.uid,
            studentName: me.name,
            studentEmail: me.email,
            department: me.department || "",
            category: body.category,
            type: body.type,
            location: body.location,
            description: body.description,
            priority: body.priority || "Medium",
            status: "Pending",
            currentAssignee: authority,
            history: [{ action: "Submitted", byRole: "Student", comment: "Complaint registered in system.", timestamp: nowIso }],
            createdAt: nowIso,
            updatedAt: nowIso,
            rating: 0,
            feedback: "",
            proofUrl: body.proofUrl || ""
        };
        db.complaints.push(c);
        db.notifications.push({
            firestoreId: `notif_${Date.now()}`,
            toUid: me.uid,
            title: `Complaint Filed (${code})`,
            message: `Your grievance in ${body.category} has been assigned to ${authority}.`,
            complaintId: firestoreId,
            read: false,
            createdAt: nowIso
        });
        saveDemoDb(db);
        return { complaint: c };
    }

    const cmpMatch = path.match(/^\/api\/complaints\/([^/]+)$/);
    if (cmpMatch && method === "PATCH") {
        const id = decodeURIComponent(cmpMatch[1]);
        const c = db.complaints.find((item) => item.firestoreId === id || item.id === id);
        if (!c) throw new Error("Complaint not found.");
        const action = body.action;
        if (action === "rate") {
            c.rating = Number(body.rating);
            c.feedback = body.feedback || "";
        } else if (action === "reopen") {
            c.status = "Reopened";
            c.history.push({ action: "Reopened", byRole: "Student", comment: body.comment, timestamp: nowIso });
        } else if (action === "accept") {
            c.status = "Accepted";
            c.history.push({ action: "Accepted", byRole: me.role, comment: body.comment || `Accepted by ${me.role}`, timestamp: nowIso });
        } else if (action === "comment") {
            c.history.push({ action: "Comment", byRole: me.role, comment: body.comment, timestamp: nowIso });
        } else if (action === "reject") {
            c.status = "Rejected";
            c.history.push({ action: "Rejected", byRole: me.role, comment: body.comment, timestamp: nowIso });
        } else if (action === "forward") {
            c.status = "Forwarded";
            c.currentAssignee = body.targetRole;
            c.history.push({ action: "Forwarded", byRole: me.role, comment: `Forwarded to ${body.targetRole}: ${body.comment}`, timestamp: nowIso });
        } else if (action === "resolve") {
            c.status = "Resolved";
            c.history.push({ action: "Resolved", byRole: me.role, comment: body.comment || "Resolved.", timestamp: nowIso });
        } else if (action === "reassign" && me.role === "Admin" && AUTHORITY_ROLES.includes(body.targetRole)) {
            c.currentAssignee = body.targetRole;
            c.history.push({ action: "Reassigned by Admin", byRole: "Admin", comment: `Reassigned to ${body.targetRole}: ${body.comment}`, timestamp: nowIso });
        }
        c.updatedAt = nowIso;
        saveDemoDb(db);
        return { complaint: c };
    }

    if (path === "/api/notifications" && method === "GET") {
        const mine = db.notifications
            .filter((n) => n.toUid === me.uid || (me.role !== "student" && n.toRole === me.role))
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        return { notifications: mine, unreadCount: mine.filter((n) => !n.read).length };
    }

    if (path === "/api/notifications/read-all" && method === "POST") {
        db.notifications.forEach((n) => {
            if (n.toUid === me.uid || (me.role !== "student" && n.toRole === me.role)) n.read = true;
        });
        saveDemoDb(db);
        return { ok: true };
    }

    const notifMatch = path.match(/^\/api\/notifications\/([^/]+)\/read$/);
    if (notifMatch && method === "PATCH") {
        const id = decodeURIComponent(notifMatch[1]);
        const n = db.notifications.find((item) => item.firestoreId === id);
        if (n) n.read = true;
        saveDemoDb(db);
        return { notification: n };
    }

    throw new Error(`Unsupported demo route: ${method} ${path}`);
}

// ---------------------------------------------------------------------------
// Public API Client
// ---------------------------------------------------------------------------
export async function apiRequest(path, options = {}) {
    const { mode, baseUrl } = await resolveBackendMode();
    if (mode === "browser-demo") {
        return handleDemoRequest(path, options);
    }

    const headers = { ...(options.headers || {}) };
    if (!(options.body instanceof ArrayBuffer) && !(options.body instanceof Blob) && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
    }
    const token = getStoredToken();
    if (token && !headers.Authorization) {
        headers.Authorization = `Bearer ${token}`;
    }

    const response = await fetch(`${baseUrl}${path}`, {
        ...options,
        headers
    });

    const text = await response.text();
    let payload = {};
    try {
        payload = text ? JSON.parse(text) : {};
    } catch {
        payload = { message: text };
    }

    if (!response.ok) {
        const err = new Error(payload.message || `Request failed (${response.status})`);
        err.code = payload.code || `http/${response.status}`;
        err.status = response.status;
        throw err;
    }

    return payload;
}

export async function uploadProofFile(file, onProgress) {
    if (!file) return "";
    const { mode, baseUrl } = await resolveBackendMode();

    if (mode === "browser-demo") {
        if (onProgress) onProgress(100);
        return new Promise((resolve) => {
            const reader = new FileReader();
            reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
            reader.onerror = () => resolve("");
            reader.readAsDataURL(file);
        });
    }

    const token = getStoredToken();
    return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", `${baseUrl}/api/upload`);
        if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
        xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");
        xhr.setRequestHeader("X-File-Name", encodeURIComponent(file.name));

        xhr.upload.addEventListener("progress", (evt) => {
            if (evt.lengthComputable && onProgress) {
                onProgress(Math.round((evt.loaded / evt.total) * 100));
            }
        });

        xhr.addEventListener("load", () => {
            if (xhr.status >= 200 && xhr.status < 300) {
                try {
                    const data = JSON.parse(xhr.responseText);
                    resolve(data.url || "");
                } catch {
                    resolve("");
                }
            } else {
                reject(new Error("Proof upload failed."));
            }
        });

        xhr.addEventListener("error", () => reject(new Error("Network error while uploading proof.")));
        xhr.send(file);
    });
}

export const listComplaints = () => apiRequest("/api/complaints");
export const createComplaint = (payload) => apiRequest("/api/complaints", { method: "POST", body: JSON.stringify(payload) });
export const updateComplaintAction = (docId, payload) =>
    apiRequest(`/api/complaints/${encodeURIComponent(docId)}`, { method: "PATCH", body: JSON.stringify(payload) });

export const listNotifications = () => apiRequest("/api/notifications");
export const markNotificationRead = (docId) =>
    apiRequest(`/api/notifications/${encodeURIComponent(docId)}/read`, { method: "PATCH" });
export const markAllNotificationsRead = () => apiRequest("/api/notifications/read-all", { method: "POST" });

export const listUsers = () => apiRequest("/api/users");
export const seedAuthorities = () => apiRequest("/api/seed", { method: "POST" });

export function subscribePolling(fetcher, onData, onError, intervalMs = 5000) {
    let active = true;
    let timer = null;

    const tick = async () => {
        if (!active) return;
        try {
            const data = await fetcher();
            if (active) onData(data);
        } catch (err) {
            if (active && onError) onError(err);
        }
    };

    tick();
    timer = setInterval(tick, intervalMs);

    return () => {
        active = false;
        if (timer) clearInterval(timer);
    };
}
