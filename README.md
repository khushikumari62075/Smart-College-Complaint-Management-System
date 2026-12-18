# Winter Campus Care — AWS Serverless Grievance Redressal & SLA Platform

**Oriental College of Technology (OCT)**  
*A cloud-native, role-based campus grievance management and 24-hour SLA auto-escalation system designed for **AWS Serverless** (`API Gateway`, `Lambda`, `DynamoDB`, `Cognito`, `S3`, `EventBridge`, `SNS`, `CloudWatch`) with a zero-dependency local AWS-parity Node.js runtime.*

---

## Why This Architecture? (Engineering Highlights)

1. **AWS Serverless Infrastructure as Code (`template.yaml`)**
   - Full **AWS SAM** specification deploying **Amazon API Gateway (HTTP API)**, **AWS Lambda (Node.js 20.x on ARM64 Graviton2)**, **Amazon Cognito** JWT authentication, **Amazon DynamoDB** with GSIs & Point-in-Time Recovery (PITR), **Amazon S3** private encrypted media storage with pre-signed PUT URLs, **Amazon EventBridge** hourly SLA cron, **Amazon SNS** escalation alerts, and **Amazon CloudWatch** alarms + AWS X-Ray tracing.
2. **Zero-Friction Local AWS-Parity Server (`server.js`)**
   - Implements the exact same REST API contracts, `scrypt` per-user salted password hashing, HMAC-SHA256 JWT tokens, server-side RBAC, atomic `CMP-YYYY-XXXX` ID counters, and 24-hour SLA escalation engine locally using pure Node.js built-ins—no external setup or API keys required to evaluate immediately.
   - Includes a seamless **Static Demo Store** fallback (`js/aws-config.js` + `js/cloud-api.js`) so static previews work without reloads or broken dependencies.
3. **Security-First Design**
   - **No Client-Side Role Spoofing:** Registration always enforces `role: "student"` server-side; authority roles (`TG`, `Warden`, `HOD`, `Dean`, `Director`, `Admin`) are verified exclusively from server-side profiles.
   - **Stored-XSS Hardening:** All user-generated descriptions, locations, comments, and feedback are escaped via `escapeHTML()`.
   - **Strict Path Traversal & Upload Guardrails:** Static and `/uploads` routes validate resolved paths; uploads enforce `image/*` or `video/*` MIME types and a 25MB size cap.
   - **Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `X-Request-Id` correlation headers on every response.

---

## System Architecture

```
+-----------------------------------------------------------------------------------+
|                                 CLIENT TIER                                       |
|        Semantic HTML5 + Mobile-First CSS + Modular ES6 Client (js/cloud-api.js)   |
|  Student Portal (index, signup, dashboard, complaint) | Authority & Admin Portals |
+---------------------------------------+-------------------------------------------+
                                        | HTTPS + Bearer JWT
           +----------------------------+----------------------------+
           | (Production: AWS SAM)                                   | (Local Dev)
           v                                                         v
+---------------------------------------------------+     +-------------------------+
|          AWS SERVERLESS BACKEND                   |     |  Node.js Parity Server  |
|  - Amazon Cognito User Pool (JWT Authorizer)      |     |  server.js              |
|  - Amazon API Gateway (HTTP API)                  |     |  - HMAC-SHA256 JWT      |
|  - AWS Lambda (Node 20 arm64 + X-Ray Tracing)     |     |  - scrypt Password Hash |
|  - Amazon DynamoDB (Users, Complaints, Notifs)    |     |  - data/db.json Store   |
|  - Amazon S3 (Pre-signed Media Proof Uploads)     |     |  - uploads/ Storage     |
|  - EventBridge (1h SLA Cron) -> Amazon SNS Alerts |     |  - Hourly/On-Demand SLA |
+---------------------------------------------------+     +-------------------------+
```

---

## Automated Routing & 24-Hour SLA Escalation

| Category | Designated Authority | Auto-Escalation Chain (SLA > 24h) |
|---|---|---|
| Hostel | `Warden` | `Warden -> HOD -> Dean -> Director` |
| Classroom | `TG` (Teacher Guardian) | `TG -> HOD -> Dean -> Director` |
| Faculty, Lab, Academic, Infrastructure | `HOD` | `HOD -> Dean -> Director` |
| Safety / Security / Ragging | `Dean` | `Dean -> Director` (+ SNS Alert) |
| Library, Wi-Fi, Canteen, Transport, Other | `Admin` | Managed by System Administrator |

---

## Project Structure

```
winter-campus-care/
├── template.yaml                  # AWS SAM Infrastructure-as-Code (Cognito, API GW, Lambda, DDB, S3, SNS)
├── server.js                      # Zero-dependency local AWS-parity API & static server
├── package.json                   # Start & test scripts
├── .github/workflows/ci.yml       # GitHub Actions CI pipeline (syntax + full test suite)
├── aws/
│   └── lambda/                    # Production AWS SDK v3 Lambda handlers
│       ├── common.mjs             # DynamoDB DocumentClient, JWT claim extractor, structured JSON logs
│       ├── complaints.mjs         # CRUD, atomic CMP-YYYY-XXXX counter, RBAC, SNS safety alerts
│       ├── notifications.mjs      # Query GSIs + Mark-as-Read
│       ├── presign.mjs            # S3 Pre-signed PUT URL generator (<=25MB image/video)
│       └── escalation.mjs         # EventBridge hourly 24h SLA escalation & SNS notifier
├── js/
│   ├── aws-config.js              # Backend mode resolver (AWS API Gateway / Local Server / Demo)
│   ├── cloud-api.js               # Unified REST + polling + upload client
│   ├── auth.js                    # Signup, Login, Password Reset, Remember Me, Route Guards
│   └── utils.js                   # Routing maps, escapeHTML, accessible modals, toasts, CSV export
├── tests/
│   └── run-tests.js               # Automated integration, RBAC, security & SLA test suite
├── index.html                     # Student Sign In & Password Reset
├── signup.html                    # Student Registration (with live password strength & validation)
├── dashboard.html                 # Student Live Tracking, Timeline, Rating & Reopen
├── complaint.html                 # Grievance Submission with Automated Routing & Media Proof Upload
├── authority-login.html           # Authority Sign In (with Reviewer Quick-Fill demo buttons)
├── authority-dashboard.html       # Role-isolated Authority Queue (Accept, Comment, Forward, Resolve, Reject)
├── admin-dashboard.html           # Master Analytics, Category Breakdown, CSV Export, Reassign & User Directory
├── notifications.html             # Real-time Grievance Alerts & Mark-All-Read
├── seed.html                      # Idempotent Authority Account Provisioning Tool
└── style.css                      # Mobile-first responsive design system
```

---

## Quick Start (Local Development)

### Prerequisites
- **Node.js 18+** (tested on Node 20 & Node 26; zero `npm install` needed for local runtime/tests)

### 1. Start the Server
```powershell
npm start
# or: node server.js
```
Open `http://127.0.0.1:3000/` in your browser.
- **Create a Student Account:** Click **Create Account** (`signup.html`), fill in your details, and sign up — you will be logged in and redirected straight to `dashboard.html`.
- **Authority Login:** Go to `authority-login.html` (default authority accounts are auto-provisioned on boot; click any **Reviewer Quick-Fill** chip or use `admin@oct.ac.in` / `Oct@12345`).

### 2. Run Automated Test Suite
```powershell
npm test
```

---

## Deploying to AWS (SAM CLI)

```bash
cd aws/lambda && npm install && cd ../..
sam build
sam deploy --guided
```
After deployment, copy the `ApiEndpoint` CloudFormation output and set it in `js/aws-config.js` (or `localStorage.setItem("wcc_aws_api_url", "<ApiEndpoint>")`).
