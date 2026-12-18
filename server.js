/**
 * Winter Campus Care — Local AWS-Parity Serverless API & Static Server
 * Zero external dependencies (built-in Node.js modules only).
 * Mirrors the AWS SAM / API Gateway / Lambda / DynamoDB / S3 / Cognito contracts.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_PORT = Number(process.env.PORT || 3000);
const DEFAULT_HOST = process.env.HOST || '127.0.0.1';
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.mjs': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.webp': 'image/webp',
    '.ico': 'image/x-icon',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.yaml': 'text/yaml; charset=utf-8',
    '.yml': 'text/yaml; charset=utf-8',
    '.md': 'text/markdown; charset=utf-8'
};

const AUTHORITY_ROLES = ['TG', 'Warden', 'HOD', 'Dean', 'Director', 'Admin'];

const CATEGORY_AUTHORITY_MAP = {
    Hostel: 'Warden',
    Classroom: 'TG',
    Faculty: 'HOD',
    Lab: 'HOD',
    Academic: 'HOD',
    Infrastructure: 'HOD',
    Safety: 'Dean',
    Library: 'Admin',
    WiFi: 'Admin',
    Canteen: 'Admin',
    Transport: 'Admin',
    Other: 'Admin'
};

const ESCALATION_CHAIN = {
    TG: 'HOD',
    Warden: 'HOD',
    HOD: 'Dean',
    Dean: 'Director'
};

const DEFAULT_AUTHORITIES = [
    { role: 'TG', name: 'Prof. Rajesh Sharma (TG)', email: 'tg@oct.ac.in', department: 'Computer Science', phone: '9876543210' },
    { role: 'Warden', name: 'Mr. Suresh Verma (Warden)', email: 'warden@oct.ac.in', department: 'Hostel Administration', phone: '9876543211' },
    { role: 'HOD', name: 'Dr. Ananya Sen (HOD)', email: 'hod@oct.ac.in', department: 'Engineering Department', phone: '9876543212' },
    { role: 'Dean', name: 'Dr. Arvind Patel (Dean)', email: 'dean@oct.ac.in', department: 'Student Affairs', phone: '9876543213' },
    { role: 'Director', name: 'Dr. K. L. Mehta (Director)', email: 'director@oct.ac.in', department: 'Office of the Director', phone: '9876543214' },
    { role: 'Admin', name: 'System Administrator', email: 'admin@oct.ac.in', department: 'IT & Administration', phone: '9876543215' }
];

const DEFAULT_AUTHORITY_PASSWORD = process.env.DEFAULT_AUTHORITY_PASSWORD || 'Oct@12345';

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
    if (!storedHash || !storedHash.includes(':')) return false;
    const [salt, keyHex] = storedHash.split(':');
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derivedBuf = crypto.scryptSync(password, salt, 64);
    if (keyBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function base64UrlEncode(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
    return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
    const padLen = (4 - (str.length % 4)) % 4;
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
    return Buffer.from(padded, 'base64').toString('utf8');
}

function createJwt(payload, secret, ttlSeconds = 86400) {
    const header = { alg: 'HS256', typ: 'JWT' };
    const now = Math.floor(Date.now() / 1000);
    const fullPayload = { ...payload, iat: now, exp: now + ttlSeconds };
    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(fullPayload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = base64UrlEncode(crypto.createHmac('sha256', secret).update(signingInput).digest());
    return `${signingInput}.${signature}`;
}

function verifyJwt(token, secret) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [encodedHeader, encodedPayload, encodedSig] = parts;
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const expectedSig = base64UrlEncode(crypto.createHmac('sha256', secret).update(signingInput).digest());
    const sigBuf = Buffer.from(encodedSig);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
        return null;
    }
    try {
        const payload = JSON.parse(base64UrlDecode(encodedPayload));
        if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
            return null;
        }
        return payload;
    } catch {
        return null;
    }
}

function sanitizeUserProfile(user) {
    if (!user) return null;
    const { passwordHash, ...safe } = user;
    return safe;
}

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
}

function createAppServer(options = {}) {
    const rootDir = options.rootDir || __dirname;
    const dataDir = options.dataDir || path.join(rootDir, 'data');
    const dataFile = options.dataFile || path.join(dataDir, 'db.json');
    const uploadsDir = options.uploadsDir || path.join(rootDir, 'uploads');
    const secretFile = path.join(dataDir, '.jwt-secret');
    const startTime = Date.now();

    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(uploadsDir, { recursive: true });

    let jwtSecret = options.jwtSecret || process.env.JWT_SECRET;
    if (!jwtSecret) {
        if (fs.existsSync(secretFile)) {
            jwtSecret = fs.readFileSync(secretFile, 'utf8').trim();
        } else {
            jwtSecret = crypto.randomBytes(32).toString('hex');
            fs.writeFileSync(secretFile, jwtSecret, 'utf8');
        }
    }

    function loadStore() {
        if (!fs.existsSync(dataFile)) {
            return {
                users: [],
                complaints: [],
                notifications: [],
                counters: {}
            };
        }
        try {
            const parsed = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
            return {
                users: Array.isArray(parsed.users) ? parsed.users : [],
                complaints: Array.isArray(parsed.complaints) ? parsed.complaints : [],
                notifications: Array.isArray(parsed.notifications) ? parsed.notifications : [],
                counters: parsed.counters && typeof parsed.counters === 'object' ? parsed.counters : {}
            };
        } catch {
            return { users: [], complaints: [], notifications: [], counters: {} };
        }
    }

    function saveStore(store) {
        const tmpFile = `${dataFile}.tmp`;
        fs.writeFileSync(tmpFile, JSON.stringify(store, null, 2), 'utf8');
        fs.renameSync(tmpFile, dataFile);
    }

    function seedAuthorities(store) {
        const logs = [];
        let changed = false;
        const nowIso = new Date().toISOString();

        for (const authItem of DEFAULT_AUTHORITIES) {
            const normalizedEmail = authItem.email.toLowerCase();
            const existing = store.users.find((u) => u.email.toLowerCase() === normalizedEmail);
            if (!existing) {
                const uid = `auth_${authItem.role.toLowerCase()}_${crypto.randomBytes(4).toString('hex')}`;
                store.users.push({
                    uid,
                    name: authItem.name,
                    email: normalizedEmail,
                    role: authItem.role,
                    department: authItem.department,
                    phone: authItem.phone,
                    passwordHash: hashPassword(DEFAULT_AUTHORITY_PASSWORD),
                    createdAt: nowIso,
                    updatedAt: nowIso
                });
                changed = true;
                logs.push(`✓ Provisioned ${authItem.role}: ${normalizedEmail}`);
            } else {
                if (existing.role !== authItem.role) {
                    existing.role = authItem.role;
                    existing.updatedAt = nowIso;
                    changed = true;
                }
                logs.push(`ℹ Authority ${normalizedEmail} verified (${authItem.role})`);
            }
        }

        if (changed) {
            saveStore(store);
        }
        return logs;
    }

    // Ensure seeded authorities exist on boot
    {
        const initialStore = loadStore();
        seedAuthorities(initialStore);
    }

    function nextComplaintCode(store) {
        const year = String(new Date().getFullYear());
        const key = `complaints_${year}`;
        const nextNum = (store.counters[key] || 0) + 1;
        store.counters[key] = nextNum;
        return `CMP-${year}-${String(nextNum).padStart(4, '0')}`;
    }

    function runEscalationCheck(store, hoursThreshold = 24) {
        const cutoffMs = Date.now() - hoursThreshold * 60 * 60 * 1000;
        let escalatedCount = 0;

        for (const c of store.complaints) {
            if (!['Pending', 'Forwarded', 'Reopened'].includes(c.status)) continue;
            const createdMs = new Date(c.createdAt || 0).getTime();
            if (!createdMs || createdMs > cutoffMs) continue;

            const nextRole = ESCALATION_CHAIN[c.currentAssignee];
            if (!nextRole) continue;

            const prevRole = c.currentAssignee;
            const nowIso = new Date().toISOString();
            c.currentAssignee = nextRole;
            c.status = 'Escalated';
            c.updatedAt = nowIso;
            c.history = Array.isArray(c.history) ? c.history : [];
            c.history.push({
                action: 'Auto-Escalated',
                byRole: 'SLA Engine',
                comment: `Pending > ${hoursThreshold}h with ${prevRole}. Escalated to ${nextRole}.`,
                timestamp: nowIso
            });

            store.notifications.push({
                firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                toRole: nextRole,
                title: `SLA Escalation (${c.id})`,
                message: `${c.id} exceeded ${hoursThreshold}h SLA under ${prevRole} and was escalated to ${nextRole}.`,
                complaintId: c.firestoreId,
                read: false,
                createdAt: nowIso
            });

            if (c.studentUid) {
                store.notifications.push({
                    firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                    toUid: c.studentUid,
                    title: `Grievance Escalated (${c.id})`,
                    message: `Your grievance was automatically escalated from ${prevRole} to ${nextRole} due to 24h SLA.`,
                    complaintId: c.firestoreId,
                    read: false,
                    createdAt: nowIso
                });
            }

            escalatedCount++;
        }

        if (escalatedCount > 0) {
            saveStore(store);
        }
        return escalatedCount;
    }

    function setSecurityHeaders(res, requestId) {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-File-Name');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        res.setHeader('X-Request-Id', requestId);
    }

    function sendJson(res, statusCode, payload, requestId) {
        setSecurityHeaders(res, requestId);
        res.writeHead(statusCode, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
        });
        res.end(JSON.stringify(payload));
    }

    function readRawBody(req, limitBytes = 2 * 1024 * 1024) {
        return new Promise((resolve, reject) => {
            const chunks = [];
            let total = 0;
            req.on('data', (chunk) => {
                total += chunk.length;
                if (total > limitBytes) {
                    const err = new Error('Payload too large');
                    err.statusCode = 413;
                    reject(err);
                    req.destroy();
                    return;
                }
                chunks.push(chunk);
            });
            req.on('end', () => resolve(Buffer.concat(chunks)));
            req.on('error', reject);
        });
    }

    async function readJsonBody(req) {
        const buf = await readRawBody(req, 2 * 1024 * 1024);
        if (!buf.length) return {};
        try {
            return JSON.parse(buf.toString('utf8'));
        } catch {
            const err = new Error('Invalid JSON request body');
            err.statusCode = 400;
            throw err;
        }
    }

    function authenticate(req, store) {
        const authHeader = req.headers.authorization || '';
        const match = authHeader.match(/^Bearer\s+(.+)$/i);
        if (!match) return null;
        const payload = verifyJwt(match[1].trim(), jwtSecret);
        if (!payload || !payload.uid) return null;
        const user = store.users.find((u) => u.uid === payload.uid);
        if (!user) return null;
        return user;
    }

    async function handleApi(req, res, pathname, requestId) {
        const store = loadStore();

        // 1. Health check
        if (req.method === 'GET' && pathname === '/api/health') {
            return sendJson(res, 200, {
                ok: true,
                service: 'winter-campus-care',
                runtime: 'node-aws-parity',
                uptimeSeconds: Math.round((Date.now() - startTime) / 1000),
                requestId,
                stats: {
                    users: store.users.length,
                    complaints: store.complaints.length,
                    notifications: store.notifications.length
                }
            }, requestId);
        }

        // 2. Seed authorities
        if (req.method === 'POST' && pathname === '/api/seed') {
            const logs = seedAuthorities(store);
            return sendJson(res, 200, { ok: true, logs }, requestId);
        }

        // 3. Register student
        if (req.method === 'POST' && pathname === '/api/auth/register') {
            const body = await readJsonBody(req);
            const name = String(body.name || '').trim();
            const email = String(body.email || '').trim().toLowerCase();
            const department = String(body.department || '').trim();
            const phone = String(body.phone || '').trim();
            const password = String(body.password || '');

            if (!name || !email || !department || !password) {
                return sendJson(res, 400, { code: 'auth/missing-fields', message: 'Please fill in all required fields.' }, requestId);
            }
            if (!isValidEmail(email)) {
                return sendJson(res, 400, { code: 'auth/invalid-email', message: 'Please enter a valid email address.' }, requestId);
            }
            if (password.length < 8) {
                return sendJson(res, 400, { code: 'auth/weak-password', message: 'Password must be at least 8 characters long.' }, requestId);
            }
            if (phone && !/^\d{10}$/.test(phone)) {
                return sendJson(res, 400, { code: 'auth/invalid-phone', message: 'Mobile number must be 10 digits.' }, requestId);
            }
            if (store.users.some((u) => u.email.toLowerCase() === email)) {
                return sendJson(res, 409, { code: 'auth/email-already-in-use', message: 'An account with this email already exists. Please sign in.' }, requestId);
            }

            const nowIso = new Date().toISOString();
            const uid = `stu_${crypto.randomBytes(8).toString('hex')}`;
            const newUser = {
                uid,
                name,
                email,
                department,
                phone,
                role: 'student', // Enforced server-side (cannot be spoofed by client)
                passwordHash: hashPassword(password),
                createdAt: nowIso,
                updatedAt: nowIso
            };

            store.users.push(newUser);
            store.notifications.push({
                firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                toUid: uid,
                title: 'Welcome to Winter Campus Care',
                message: `Your student account for ${department} is active. You can now submit and track grievances in real time.`,
                read: false,
                createdAt: nowIso
            });
            saveStore(store);

            const token = createJwt({ uid: newUser.uid, email: newUser.email, role: newUser.role }, jwtSecret, 7 * 86400);
            return sendJson(res, 201, {
                token,
                user: { uid: newUser.uid, email: newUser.email },
                profile: sanitizeUserProfile(newUser)
            }, requestId);
        }

        // 4. Login
        if (req.method === 'POST' && pathname === '/api/auth/login') {
            const body = await readJsonBody(req);
            const email = String(body.email || '').trim().toLowerCase();
            const password = String(body.password || '');
            const rememberMe = Boolean(body.rememberMe);

            if (!email || !password) {
                return sendJson(res, 400, { code: 'auth/missing-fields', message: 'Please enter both email and password.' }, requestId);
            }

            const user = store.users.find((u) => u.email.toLowerCase() === email);
            if (!user || !verifyPassword(password, user.passwordHash)) {
                return sendJson(res, 401, { code: 'auth/invalid-credential', message: 'Invalid email or password. Please verify your credentials.' }, requestId);
            }

            const ttl = rememberMe ? 7 * 86400 : 86400;
            const token = createJwt({ uid: user.uid, email: user.email, role: user.role }, jwtSecret, ttl);
            return sendJson(res, 200, {
                token,
                user: { uid: user.uid, email: user.email },
                profile: sanitizeUserProfile(user)
            }, requestId);
        }

        // 5. Password reset
        if (req.method === 'POST' && pathname === '/api/auth/reset-password') {
            const body = await readJsonBody(req);
            const email = String(body.email || '').trim().toLowerCase();
            if (!isValidEmail(email)) {
                return sendJson(res, 400, { message: 'Please provide a valid email address.' }, requestId);
            }
            const user = store.users.find((u) => u.email.toLowerCase() === email);
            if (user && body.newPassword && body.resetDemoConfirm === true) {
                if (String(body.newPassword).length < 8) {
                    return sendJson(res, 400, { message: 'New password must be at least 8 characters long.' }, requestId);
                }
                user.passwordHash = hashPassword(String(body.newPassword));
                user.updatedAt = new Date().toISOString();
                saveStore(store);
                return sendJson(res, 200, { ok: true, updated: true, message: 'Password updated successfully. You can now sign in.' }, requestId);
            }
            return sendJson(res, 200, {
                ok: true,
                updated: false,
                message: 'Password reset request processed. In production AWS Cognito sends a verification code to your email.'
            }, requestId);
        }

        // Auth required below this point
        const currentUser = authenticate(req, store);
        if (!currentUser) {
            return sendJson(res, 401, { code: 'auth/unauthorized', message: 'Authentication required. Please sign in.' }, requestId);
        }

        // 6. Current user profile
        if (req.method === 'GET' && pathname === '/api/auth/me') {
            return sendJson(res, 200, {
                user: { uid: currentUser.uid, email: currentUser.email },
                profile: sanitizeUserProfile(currentUser)
            }, requestId);
        }

        // 7. Users directory (Admin only)
        if (req.method === 'GET' && pathname === '/api/users') {
            if (currentUser.role !== 'Admin') {
                return sendJson(res, 403, { message: 'Forbidden: Admin access required.' }, requestId);
            }
            const users = store.users.map(sanitizeUserProfile);
            return sendJson(res, 200, { users }, requestId);
        }

        // 8. Upload proof media (S3 pre-signed URL equivalent)
        if (req.method === 'POST' && pathname === '/api/upload') {
            const contentType = String(req.headers['content-type'] || '').toLowerCase();
            let fileBuffer;
            let fileName;
            let fileMime;

            if (contentType.includes('application/json')) {
                const body = await readRawBody(req, 36 * 1024 * 1024);
                const parsed = JSON.parse(body.toString('utf8'));
                fileName = String(parsed.filename || 'proof.bin');
                fileMime = String(parsed.contentType || '');
                fileBuffer = Buffer.from(String(parsed.dataBase64 || ''), 'base64');
            } else {
                fileName = decodeURIComponent(String(req.headers['x-file-name'] || 'proof.bin'));
                fileMime = contentType.split(';')[0];
                fileBuffer = await readRawBody(req, MAX_UPLOAD_BYTES);
            }

            if (!fileBuffer || !fileBuffer.length) {
                return sendJson(res, 400, { message: 'Empty file upload.' }, requestId);
            }
            if (fileBuffer.length > MAX_UPLOAD_BYTES) {
                return sendJson(res, 413, { message: 'Attached file exceeds 25MB limit.' }, requestId);
            }
            if (!/^image\/|^video\//.test(fileMime)) {
                return sendJson(res, 400, { message: 'Only image or video proof files are permitted.' }, requestId);
            }

            const sanitized = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
            const userUploadDir = path.join(uploadsDir, currentUser.uid);
            fs.mkdirSync(userUploadDir, { recursive: true });
            const storedName = `${Date.now()}_${sanitized}`;
            fs.writeFileSync(path.join(userUploadDir, storedName), fileBuffer);

            return sendJson(res, 201, {
                url: `/uploads/${encodeURIComponent(currentUser.uid)}/${encodeURIComponent(storedName)}`,
                size: fileBuffer.length,
                contentType: fileMime
            }, requestId);
        }

        // 9. Complaints: List
        if (req.method === 'GET' && pathname === '/api/complaints') {
            const escalatedCount = runEscalationCheck(store, 24);
            let list;
            if (currentUser.role === 'student') {
                list = store.complaints.filter((c) => c.studentUid === currentUser.uid);
            } else if (currentUser.role === 'Admin') {
                list = [...store.complaints];
            } else {
                list = store.complaints.filter((c) => c.currentAssignee === currentUser.role);
            }

            list.sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
            return sendJson(res, 200, { complaints: list, escalatedCount }, requestId);
        }

        // 10. Complaints: Create
        if (req.method === 'POST' && pathname === '/api/complaints') {
            if (currentUser.role !== 'student' && currentUser.role !== 'Admin') {
                return sendJson(res, 403, { message: 'Only students can lodge complaints.' }, requestId);
            }
            const body = await readJsonBody(req);
            const category = String(body.category || '').trim();
            const type = String(body.type || '').trim();
            const location = String(body.location || '').trim();
            const description = String(body.description || '').trim();
            const priority = ['Low', 'Medium', 'High'].includes(body.priority) ? body.priority : 'Medium';
            const proofUrl = String(body.proofUrl || '').trim();

            if (!category || !type || !location || !description) {
                return sendJson(res, 400, { message: 'Please fill all required complaint fields.' }, requestId);
            }

            const authority = CATEGORY_AUTHORITY_MAP[category] || 'Admin';
            const complaintCode = nextComplaintCode(store);
            const nowIso = new Date().toISOString();
            const firestoreId = `cmp_${crypto.randomBytes(6).toString('hex')}`;

            const newComplaint = {
                firestoreId,
                id: complaintCode,
                studentUid: currentUser.uid,
                studentName: currentUser.name || currentUser.email,
                studentEmail: currentUser.email,
                department: currentUser.department || '',
                category,
                type,
                location,
                description,
                priority,
                status: 'Pending',
                currentAssignee: authority,
                history: [
                    {
                        action: 'Submitted',
                        byRole: 'Student',
                        comment: 'Complaint registered in system.',
                        timestamp: nowIso
                    }
                ],
                createdAt: nowIso,
                updatedAt: nowIso,
                rating: 0,
                feedback: '',
                proofUrl
            };

            store.complaints.push(newComplaint);

            store.notifications.push({
                firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                toUid: currentUser.uid,
                title: `Complaint Filed (${complaintCode})`,
                message: `Your grievance in ${category} has been assigned to ${authority}.`,
                complaintId: firestoreId,
                read: false,
                createdAt: nowIso
            });

            store.notifications.push({
                firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                toRole: authority,
                title: `New Grievance Assigned (${complaintCode})`,
                message: `${priority} priority ${category} grievance at ${location} submitted by ${newComplaint.studentName}.`,
                complaintId: firestoreId,
                read: false,
                createdAt: nowIso
            });

            saveStore(store);
            return sendJson(res, 201, { complaint: newComplaint }, requestId);
        }

        // 11. Complaints: Update / Lifecycle transitions
        const complaintMatch = pathname.match(/^\/api\/complaints\/([^/]+)$/);
        if (req.method === 'PATCH' && complaintMatch) {
            const targetId = decodeURIComponent(complaintMatch[1]);
            const complaint = store.complaints.find((c) => c.firestoreId === targetId || c.id === targetId);
            if (!complaint) {
                return sendJson(res, 404, { message: 'Complaint not found.' }, requestId);
            }

            const body = await readJsonBody(req);
            const action = String(body.action || '').trim();
            const nowIso = new Date().toISOString();

            const isOwnerStudent = complaint.studentUid === currentUser.uid;
            const isAssignedAuthority = AUTHORITY_ROLES.includes(currentUser.role) &&
                (complaint.currentAssignee === currentUser.role || currentUser.role === 'Admin');

            if (action === 'rate') {
                if (!isOwnerStudent) return sendJson(res, 403, { message: 'Forbidden.' }, requestId);
                if (complaint.status !== 'Resolved') {
                    return sendJson(res, 400, { message: 'Only resolved complaints can be rated.' }, requestId);
                }
                const rating = Number(body.rating);
                if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
                    return sendJson(res, 400, { message: 'Rating must be between 1 and 5.' }, requestId);
                }
                complaint.rating = rating;
                complaint.feedback = String(body.feedback || '').trim();
                complaint.updatedAt = nowIso;
                saveStore(store);
                return sendJson(res, 200, { complaint }, requestId);
            }

            if (action === 'reopen') {
                if (!isOwnerStudent) return sendJson(res, 403, { message: 'Forbidden.' }, requestId);
                if (complaint.status !== 'Resolved') {
                    return sendJson(res, 400, { message: 'Only resolved complaints can be reopened.' }, requestId);
                }
                const reason = String(body.comment || '').trim();
                if (!reason) {
                    return sendJson(res, 400, { message: 'A reason is required to reopen a complaint.' }, requestId);
                }
                complaint.status = 'Reopened';
                complaint.updatedAt = nowIso;
                complaint.history.push({ action: 'Reopened', byRole: 'Student', comment: reason, timestamp: nowIso });
                if (complaint.currentAssignee) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toRole: complaint.currentAssignee,
                        title: `Complaint Reopened (${complaint.id})`,
                        message: `Student reopened ${complaint.id}: "${reason}".`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
                saveStore(store);
                return sendJson(res, 200, { complaint }, requestId);
            }

            if (action === 'reassign') {
                if (currentUser.role !== 'Admin') {
                    return sendJson(res, 403, { message: 'Forbidden: Only Admin can reassign grievances.' }, requestId);
                }
                const newRole = String(body.targetRole || '').trim();
                const reason = String(body.comment || '').trim();
                if (!AUTHORITY_ROLES.includes(newRole)) {
                    return sendJson(res, 400, { message: 'Invalid destination authority role.' }, requestId);
                }
                if (!reason) {
                    return sendJson(res, 400, { message: 'Administrative reason is required.' }, requestId);
                }
                complaint.currentAssignee = newRole;
                complaint.updatedAt = nowIso;
                complaint.history.push({
                    action: 'Reassigned by Admin',
                    byRole: 'Admin',
                    comment: `Reassigned to ${newRole}: ${reason}`,
                    timestamp: nowIso
                });
                store.notifications.push({
                    firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                    toRole: newRole,
                    title: `Complaint Reassigned to You (${complaint.id})`,
                    message: `Admin reassigned ${complaint.id} to you: "${reason}"`,
                    complaintId: complaint.firestoreId,
                    read: false,
                    createdAt: nowIso
                });
                saveStore(store);
                return sendJson(res, 200, { complaint }, requestId);
            }

            // Authority lifecycle actions
            if (!isAssignedAuthority) {
                return sendJson(res, 403, { message: 'Forbidden: Complaint is not assigned to your authority role.' }, requestId);
            }

            if (['Resolved', 'Rejected'].includes(complaint.status)) {
                return sendJson(res, 400, { message: 'Cannot modify a terminal (Resolved/Rejected) complaint.' }, requestId);
            }

            if (action === 'accept') {
                const note = String(body.comment || '').trim() || `Complaint accepted by ${currentUser.role} (${currentUser.name}).`;
                complaint.status = 'Accepted';
                complaint.updatedAt = nowIso;
                complaint.history.push({ action: 'Accepted', byRole: currentUser.role, comment: note, timestamp: nowIso });
                if (complaint.studentUid) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toUid: complaint.studentUid,
                        title: `Complaint Accepted (${complaint.id})`,
                        message: `${currentUser.role} has accepted your grievance and begun review.`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
            } else if (action === 'comment') {
                const comment = String(body.comment || '').trim();
                if (!comment) return sendJson(res, 400, { message: 'Comment cannot be empty.' }, requestId);
                complaint.updatedAt = nowIso;
                complaint.history.push({ action: 'Comment', byRole: currentUser.role, comment, timestamp: nowIso });
                if (complaint.studentUid) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toUid: complaint.studentUid,
                        title: `New Comment on ${complaint.id}`,
                        message: `${currentUser.role}: "${comment}"`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
            } else if (action === 'reject') {
                const reason = String(body.comment || '').trim();
                if (!reason) return sendJson(res, 400, { message: 'Rejection justification is required.' }, requestId);
                complaint.status = 'Rejected';
                complaint.updatedAt = nowIso;
                complaint.history.push({ action: 'Rejected', byRole: currentUser.role, comment: reason, timestamp: nowIso });
                if (complaint.studentUid) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toUid: complaint.studentUid,
                        title: `Complaint Rejected (${complaint.id})`,
                        message: `Reason: ${reason}`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
            } else if (action === 'forward') {
                const targetRole = String(body.targetRole || '').trim();
                const comment = String(body.comment || '').trim();
                if (!AUTHORITY_ROLES.includes(targetRole) || targetRole === currentUser.role) {
                    return sendJson(res, 400, { message: 'Please select a valid target authority.' }, requestId);
                }
                if (!comment) return sendJson(res, 400, { message: 'Forwarding comment is required.' }, requestId);
                complaint.status = 'Forwarded';
                complaint.currentAssignee = targetRole;
                complaint.updatedAt = nowIso;
                complaint.history.push({
                    action: 'Forwarded',
                    byRole: currentUser.role,
                    comment: `Forwarded to ${targetRole}: ${comment}`,
                    timestamp: nowIso
                });
                store.notifications.push({
                    firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                    toRole: targetRole,
                    title: `Complaint Forwarded (${complaint.id})`,
                    message: `${currentUser.role} forwarded grievance ${complaint.id} to you: "${comment}"`,
                    complaintId: complaint.firestoreId,
                    read: false,
                    createdAt: nowIso
                });
                if (complaint.studentUid) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toUid: complaint.studentUid,
                        title: `Complaint Forwarded (${complaint.id})`,
                        message: `Your grievance has been forwarded to ${targetRole} for resolution.`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
            } else if (action === 'resolve') {
                const comment = String(body.comment || '').trim() || 'Grievance resolved successfully.';
                complaint.status = 'Resolved';
                complaint.updatedAt = nowIso;
                complaint.history.push({ action: 'Resolved', byRole: currentUser.role, comment, timestamp: nowIso });
                if (complaint.studentUid) {
                    store.notifications.push({
                        firestoreId: `notif_${crypto.randomBytes(6).toString('hex')}`,
                        toUid: complaint.studentUid,
                        title: `Complaint Resolved (${complaint.id})`,
                        message: `Your grievance has been resolved by ${currentUser.role}. Please review and submit your feedback.`,
                        complaintId: complaint.firestoreId,
                        read: false,
                        createdAt: nowIso
                    });
                }
            } else {
                return sendJson(res, 400, { message: `Unsupported complaint action: ${action}` }, requestId);
            }

            saveStore(store);
            return sendJson(res, 200, { complaint }, requestId);
        }

        // 12. Notifications: List
        if (req.method === 'GET' && pathname === '/api/notifications') {
            const mine = store.notifications.filter((n) => {
                if (n.toUid && n.toUid === currentUser.uid) return true;
                if (currentUser.role !== 'student' && n.toRole === currentUser.role) return true;
                return false;
            });
            mine.sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
            const unreadCount = mine.filter((n) => !n.read).length;
            return sendJson(res, 200, { notifications: mine, unreadCount }, requestId);
        }

        // 13. Notifications: Mark all read
        if (req.method === 'POST' && pathname === '/api/notifications/read-all') {
            let updated = 0;
            for (const n of store.notifications) {
                const belongs = (n.toUid && n.toUid === currentUser.uid) ||
                    (currentUser.role !== 'student' && n.toRole === currentUser.role);
                if (belongs && !n.read) {
                    n.read = true;
                    updated++;
                }
            }
            if (updated > 0) saveStore(store);
            return sendJson(res, 200, { ok: true, updated }, requestId);
        }

        // 14. Notifications: Mark single read
        const notifMatch = pathname.match(/^\/api\/notifications\/([^/]+)\/read$/);
        if (req.method === 'PATCH' && notifMatch) {
            const notifId = decodeURIComponent(notifMatch[1]);
            const notif = store.notifications.find((n) => n.firestoreId === notifId);
            if (!notif) return sendJson(res, 404, { message: 'Notification not found.' }, requestId);
            const belongs = (notif.toUid && notif.toUid === currentUser.uid) ||
                (currentUser.role !== 'student' && notif.toRole === currentUser.role);
            if (!belongs) return sendJson(res, 403, { message: 'Forbidden.' }, requestId);
            notif.read = true;
            saveStore(store);
            return sendJson(res, 200, { notification: notif }, requestId);
        }

        return sendJson(res, 404, { message: `Unknown API route: ${req.method} ${pathname}` }, requestId);
    }

    const server = http.createServer(async (req, res) => {
        const requestId = crypto.randomBytes(6).toString('hex');
        const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
        const pathname = decodeURIComponent(parsedUrl.pathname);

        if (req.method === 'OPTIONS') {
            setSecurityHeaders(res, requestId);
            res.writeHead(204);
            res.end();
            return;
        }

        if (pathname.startsWith('/api/')) {
            try {
                await handleApi(req, res, pathname, requestId);
            } catch (err) {
                const status = err.statusCode || 500;
                console.error(JSON.stringify({
                    level: 'ERROR',
                    requestId,
                    method: req.method,
                    pathname,
                    message: err.message
                }));
                sendJson(res, status, { message: err.message || 'Internal Server Error' }, requestId);
            }
            return;
        }

        // Static file serving with strict path traversal protection
        let reqPath = pathname === '/' || pathname === '' ? '/index.html' : pathname;
        const baseDir = reqPath.startsWith('/uploads/') ? uploadsDir : rootDir;
        const relativeTarget = reqPath.startsWith('/uploads/') ? reqPath.replace(/^\/uploads\//, '') : reqPath.replace(/^\/+/, '');
        const resolvedPath = path.resolve(baseDir, relativeTarget);

        if (!resolvedPath.startsWith(path.resolve(baseDir))) {
            setSecurityHeaders(res, requestId);
            res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
            res.end('403 Forbidden');
            return;
        }

        fs.stat(resolvedPath, (err, stats) => {
            if (err || !stats.isFile()) {
                setSecurityHeaders(res, requestId);
                res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
                res.end('404 Not Found: ' + reqPath);
                return;
            }

            const ext = path.extname(resolvedPath).toLowerCase();
            const contentType = MIME_TYPES[ext] || 'application/octet-stream';

            setSecurityHeaders(res, requestId);
            res.writeHead(200, {
                'Content-Type': contentType,
                'Cache-Control': 'no-cache'
            });

            fs.createReadStream(resolvedPath).pipe(res);
        });
    });

    server.runEscalationCheck = () => {
        const store = loadStore();
        return runEscalationCheck(store, 24);
    };

    return server;
}

if (require.main === module) {
    const server = createAppServer();
    server.listen(DEFAULT_PORT, DEFAULT_HOST, () => {
        console.log(JSON.stringify({
            level: 'INFO',
            service: 'winter-campus-care',
            message: `Server running at http://${DEFAULT_HOST}:${DEFAULT_PORT}/`,
            mode: 'local-aws-parity'
        }));
    });
}

module.exports = {
    createAppServer,
    CATEGORY_AUTHORITY_MAP,
    AUTHORITY_ROLES,
    ESCALATION_CHAIN,
    DEFAULT_AUTHORITIES
};
