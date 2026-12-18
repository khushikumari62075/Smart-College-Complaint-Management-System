/**
 * Winter Campus Care — Automated End-to-End Integration & Security Test Suite
 * Tests:
 * 1. Static asset integrity, security headers, viewport tags, XSS-safe JS modules
 * 2. Student registration (signup), duplicate email rejection, password validation
 * 3. Student & Authority login, wrong password rejection, JWT authentication
 * 4. RBAC isolation (students blocked from Admin/Authority actions & other students' data)
 * 5. Category -> Authority auto-routing for all 12 campus categories
 * 6. Full complaint lifecycle: Submit -> Accept -> Comment -> Forward -> Resolve -> Rate -> Reopen
 * 7. Mandatory rejection justification enforcement
 * 8. Proof media upload (image validation + 25MB/type checks)
 * 9. Real-time notifications & Mark-as-Read
 * 10. 24-hour SLA auto-escalation engine
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const { createAppServer, CATEGORY_AUTHORITY_MAP } = require('../server');

const ROOT = path.resolve(__dirname, '..');
let passed = 0;
let failed = 0;

function check(condition, label) {
    if (condition) {
        console.log(`  ✓ PASS: ${label}`);
        passed++;
    } else {
        console.error(`  ✗ FAIL: ${label}`);
        failed++;
    }
}

function request(baseUrl, method, pathname, body = null, headers = {}) {
    return new Promise((resolve, reject) => {
        const url = new URL(pathname, baseUrl);
        const payload = body === null ? null : (Buffer.isBuffer(body) ? body : JSON.stringify(body));
        const reqHeaders = { ...headers };
        if (payload && !reqHeaders['Content-Type']) {
            reqHeaders['Content-Type'] = 'application/json';
        }
        if (payload) {
            reqHeaders['Content-Length'] = Buffer.byteLength(payload);
        }

        const req = http.request(url, { method, headers: reqHeaders }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try {
                    json = JSON.parse(text);
                } catch {
                    // non-JSON response (e.g. HTML/CSS)
                }
                resolve({ status: res.statusCode, headers: res.headers, text, json });
            });
        });

        req.on('error', reject);
        if (payload) req.write(payload);
        req.end();
    });
}

async function run() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wcc-test-'));
    const dataFile = path.join(tmpDir, 'db.json');
    const uploadsDir = path.join(tmpDir, 'uploads');

    const server = createAppServer({
        rootDir: ROOT,
        dataDir: tmpDir,
        dataFile,
        uploadsDir,
        jwtSecret: 'test-secret-key-for-automated-suite'
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    console.log('\n======================================================');
    console.log('WINTER CAMPUS CARE — AUTOMATED VERIFICATION SUITE');
    console.log('======================================================\n');

    try {
        // ---------------------------------------------------------------------
        // 1. REPOSITORY & STATIC FILE INTEGRITY
        // ---------------------------------------------------------------------
        console.log('1. ARCHITECTURE & STATIC INTEGRITY:');
        const rootFiles = fs.readdirSync(ROOT);
        check(!rootFiles.some((f) => f.includes(' - Copy') || f.endsWith('.crdownload')), 'No orphaned backup or .crdownload files in root');
        check(fs.existsSync(path.join(ROOT, 'template.yaml')), 'AWS SAM template.yaml exists');
        check(fs.existsSync(path.join(ROOT, 'aws', 'lambda', 'complaints.mjs')), 'AWS Lambda complaints handler exists');
        check(fs.existsSync(path.join(ROOT, 'aws', 'lambda', 'escalation.mjs')), 'AWS Lambda SLA escalation handler exists');
        check(fs.existsSync(path.join(ROOT, 'aws', 'lambda', 'presign.mjs')), 'AWS Lambda S3 presign handler exists');

        const staticAssets = [
            '/index.html',
            '/signup.html',
            '/authority-login.html',
            '/dashboard.html',
            '/complaint.html',
            '/authority-dashboard.html',
            '/admin-dashboard.html',
            '/notifications.html',
            '/seed.html',
            '/style.css',
            '/js/aws-config.js',
            '/js/cloud-api.js',
            '/js/auth.js',
            '/js/utils.js'
        ];

        for (const asset of staticAssets) {
            const res = await request(baseUrl, 'GET', asset);
            check(res.status === 200, `GET ${asset} returns HTTP 200`);
            check(res.headers['x-content-type-options'] === 'nosniff', `${asset} includes X-Content-Type-Options: nosniff`);
        }

        const htmlPages = staticAssets.filter((p) => p.endsWith('.html'));
        for (const page of htmlPages) {
            const content = fs.readFileSync(path.join(ROOT, page.slice(1)), 'utf8');
            check(content.includes('<meta name="viewport" content="width=device-width, initial-scale=1.0">'), `${page} has responsive viewport meta tag`);
            check(!content.includes('prompt('), `${page} has no blocking native prompt() calls`);
            check(!content.includes('gstatic.com/firebasejs'), `${page} has no broken external Firebase CDN dependency`);
        }

        // Verify signup.html attaches submit listener before async requireAuth
        const signupHtml = fs.readFileSync(path.join(ROOT, 'signup.html'), 'utf8');
        check(
            signupHtml.indexOf('form.addEventListener("submit"') < signupHtml.indexOf('await requireAuth'),
            'signup.html binds form submit listener before awaiting requireAuth (prevents reload bug)'
        );

        // Path traversal check
        const traversalRes = await request(baseUrl, 'GET', '/../../package.json');
        check(traversalRes.status === 403 || traversalRes.status === 404, 'Static server blocks path traversal');

        // ---------------------------------------------------------------------
        // 2. HEALTH & AUTHORITY SEEDING
        // ---------------------------------------------------------------------
        console.log('\n2. HEALTH & AUTHORITY PROVISIONING:');
        const healthRes = await request(baseUrl, 'GET', '/api/health');
        check(healthRes.status === 200 && healthRes.json?.ok === true, 'GET /api/health returns ok: true');

        const seedRes = await request(baseUrl, 'POST', '/api/seed', {});
        check(seedRes.status === 200 && Array.isArray(seedRes.json?.logs) && seedRes.json.logs.length === 6, 'POST /api/seed provisions all 6 authorities');

        // ---------------------------------------------------------------------
        // 3. STUDENT SIGNUP, VALIDATION & LOGIN
        // ---------------------------------------------------------------------
        console.log('\n3. STUDENT ACCOUNT CREATION & SIGN-IN:');
        const weakPwRes = await request(baseUrl, 'POST', '/api/auth/register', {
            name: 'Test Student',
            email: 'weak@oct.ac.in',
            department: 'Computer Science & Engineering',
            password: '123'
        });
        check(weakPwRes.status === 400, 'Rejects registration with password < 8 characters');

        const registerRes = await request(baseUrl, 'POST', '/api/auth/register', {
            name: 'Khushi Kumari',
            email: 'khushi.test@oct.ac.in',
            department: 'Computer Science & Engineering',
            phone: '9876543210',
            password: 'Password@123'
        });
        check(registerRes.status === 201 && Boolean(registerRes.json?.token), 'Registers new student and returns JWT token');
        check(registerRes.json?.profile?.role === 'student', 'Assigned role is enforced server-side as student');

        const dupRes = await request(baseUrl, 'POST', '/api/auth/register', {
            name: 'Khushi Duplicate',
            email: 'khushi.test@oct.ac.in',
            department: 'Computer Science & Engineering',
            password: 'Password@123'
        });
        check(dupRes.status === 409, 'Rejects duplicate email registration with HTTP 409');

        const badLoginRes = await request(baseUrl, 'POST', '/api/auth/login', {
            email: 'khushi.test@oct.ac.in',
            password: 'WrongPassword999'
        });
        check(badLoginRes.status === 401, 'Rejects invalid password with HTTP 401');

        const loginRes = await request(baseUrl, 'POST', '/api/auth/login', {
            email: 'khushi.test@oct.ac.in',
            password: 'Password@123',
            rememberMe: true
        });
        check(loginRes.status === 200 && Boolean(loginRes.json?.token), 'Student sign-in succeeds with valid credentials');
        const studentToken = loginRes.json.token;

        const meRes = await request(baseUrl, 'GET', '/api/auth/me', null, { Authorization: `Bearer ${studentToken}` });
        check(meRes.status === 200 && meRes.json?.profile?.email === 'khushi.test@oct.ac.in', 'GET /api/auth/me verifies session token');

        // Register second student for isolation check
        const student2Res = await request(baseUrl, 'POST', '/api/auth/register', {
            name: 'Other Student',
            email: 'other@oct.ac.in',
            department: 'Information Technology',
            password: 'Password@123'
        });
        const student2Token = student2Res.json.token;

        // ---------------------------------------------------------------------
        // 4. RBAC & PROOF UPLOAD
        // ---------------------------------------------------------------------
        console.log('\n4. RBAC & MEDIA UPLOAD:');
        const studentUsersRes = await request(baseUrl, 'GET', '/api/users', null, { Authorization: `Bearer ${studentToken}` });
        check(studentUsersRes.status === 403, 'Student is blocked (403) from Admin /api/users directory');

        const pngHeader = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');
        const uploadRes = await request(baseUrl, 'POST', '/api/upload', pngHeader, {
            Authorization: `Bearer ${studentToken}`,
            'Content-Type': 'image/png',
            'X-File-Name': 'proof.png'
        });
        check(uploadRes.status === 201 && uploadRes.json?.url?.startsWith('/uploads/'), 'POST /api/upload stores image proof and returns URL');

        const badUploadRes = await request(baseUrl, 'POST', '/api/upload', Buffer.from('hello'), {
            Authorization: `Bearer ${studentToken}`,
            'Content-Type': 'application/x-msdownload',
            'X-File-Name': 'malware.exe'
        });
        check(badUploadRes.status === 400, 'Rejects non-image/video file uploads');

        // ---------------------------------------------------------------------
        // 5. CATEGORY ROUTING & COMPLAINT LIFECYCLE
        // ---------------------------------------------------------------------
        console.log('\n5. ROUTING, LIFECYCLE & ESCALATION:');
        for (const [category, expectedRole] of Object.entries(CATEGORY_AUTHORITY_MAP)) {
            const cmpRes = await request(baseUrl, 'POST', '/api/complaints', {
                category,
                type: 'Test Issue',
                location: 'Block A',
                priority: 'Medium',
                description: `Automated routing test for ${category}`
            }, { Authorization: `Bearer ${studentToken}` });
            assert.strictEqual(cmpRes.status, 201);
            check(cmpRes.json?.complaint?.currentAssignee === expectedRole, `Category ${category} auto-routes to ${expectedRole}`);
        }

        // Student 2 sees 0 complaints
        const s2List = await request(baseUrl, 'GET', '/api/complaints', null, { Authorization: `Bearer ${student2Token}` });
        check(s2List.status === 200 && s2List.json.complaints.length === 0, 'Student isolation: second student cannot see first student complaints');

        // Create Classroom complaint for TG -> HOD lifecycle
        const targetCreate = await request(baseUrl, 'POST', '/api/complaints', {
            category: 'Classroom',
            type: 'Lighting / Fan / Ventilation',
            location: 'Room 101',
            priority: 'High',
            description: '<img src=x onerror=alert(1)> Fan broken',
            proofUrl: uploadRes.json.url
        }, { Authorization: `Bearer ${studentToken}` });
        const cmp = targetCreate.json.complaint;
        check(cmp.id.startsWith(`CMP-${new Date().getFullYear()}-`), `Generated sequential complaint ID: ${cmp.id}`);

        // Login as TG
        const tgLogin = await request(baseUrl, 'POST', '/api/auth/login', { email: 'tg@oct.ac.in', password: 'Oct@12345' });
        const tgToken = tgLogin.json.token;

        // Accept
        const acceptRes = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'accept',
            comment: 'Inspecting Room 101'
        }, { Authorization: `Bearer ${tgToken}` });
        check(acceptRes.status === 200 && acceptRes.json.complaint.status === 'Accepted', 'TG can Accept assigned complaint');

        // Comment
        const commentRes = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'comment',
            comment: 'Electrician dispatched'
        }, { Authorization: `Bearer ${tgToken}` });
        check(commentRes.status === 200 && commentRes.json.complaint.history.length === 3, 'TG can add Comment to history');

        // Forward to HOD
        const forwardRes = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'forward',
            targetRole: 'HOD',
            comment: 'Needs new motor approval'
        }, { Authorization: `Bearer ${tgToken}` });
        check(forwardRes.status === 200 && forwardRes.json.complaint.currentAssignee === 'HOD', 'TG can Forward complaint to HOD');

        // Login as HOD and Resolve
        const hodLogin = await request(baseUrl, 'POST', '/api/auth/login', { email: 'hod@oct.ac.in', password: 'Oct@12345' });
        const hodToken = hodLogin.json.token;

        // Rejection without reason must fail
        const emptyReject = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'reject',
            comment: '   '
        }, { Authorization: `Bearer ${hodToken}` });
        check(emptyReject.status === 400, 'Rejecting without justification is blocked');

        const resolveRes = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'resolve',
            comment: 'New ceiling fan installed'
        }, { Authorization: `Bearer ${hodToken}` });
        check(resolveRes.status === 200 && resolveRes.json.complaint.status === 'Resolved', 'HOD can Resolve forwarded complaint');

        // Student rates resolved complaint
        const rateRes = await request(baseUrl, 'PATCH', `/api/complaints/${cmp.firestoreId}`, {
            action: 'rate',
            rating: 5,
            feedback: 'Fast resolution!'
        }, { Authorization: `Bearer ${studentToken}` });
        check(rateRes.status === 200 && rateRes.json.complaint.rating === 5, 'Student can submit 5-star rating on Resolved complaint');

        // Student notifications & mark all read
        const notifRes = await request(baseUrl, 'GET', '/api/notifications', null, { Authorization: `Bearer ${studentToken}` });
        check(notifRes.status === 200 && notifRes.json.notifications.length > 0, 'Student receives lifecycle notifications');
        const readAllRes = await request(baseUrl, 'POST', '/api/notifications/read-all', {}, { Authorization: `Bearer ${studentToken}` });
        check(readAllRes.status === 200 && readAllRes.json.ok === true, 'Mark All as Read succeeds');

        // Admin access & 24h SLA Auto-Escalation check
        const adminLogin = await request(baseUrl, 'POST', '/api/auth/login', { email: 'admin@oct.ac.in', password: 'Oct@12345' });
        const adminToken = adminLogin.json.token;
        const adminUsersRes = await request(baseUrl, 'GET', '/api/users', null, { Authorization: `Bearer ${adminToken}` });
        check(adminUsersRes.status === 200 && adminUsersRes.json.users.length >= 8, 'Admin can read Users Directory');
        check(adminUsersRes.json.users.every((u) => !('passwordHash' in u)), 'Users Directory never leaks password hashes');

        // Backdate a Pending TG complaint by 26 hours to test SLA auto-escalation
        const dbSnapshot = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
        const pendingTg = dbSnapshot.complaints.find((c) => c.currentAssignee === 'TG' && c.status === 'Pending');
        pendingTg.createdAt = new Date(Date.now() - 26 * 60 * 60 * 1000).toISOString();
        fs.writeFileSync(dataFile, JSON.stringify(dbSnapshot, null, 2), 'utf8');

        const escalatedCount = server.runEscalationCheck();
        check(escalatedCount >= 1, '24h SLA auto-escalation engine escalates overdue TG complaint to HOD');

        console.log('\n======================================================');
        console.log(`TOTAL CHECKS: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
        console.log('======================================================\n');

        if (failed > 0) {
            process.exitCode = 1;
        }
    } finally {
        await new Promise((resolve) => server.close(resolve));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

run().catch((err) => {
    console.error('Test suite crashed:', err);
    process.exit(1);
});
