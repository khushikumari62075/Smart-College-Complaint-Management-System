/**
 * Shared Constants, XSS Sanitization, Accessible Modals, Toasts, and CSV Export
 * Single source of truth for Oriental College of Technology Grievance Routing.
 */

export const AUTHORITY_ROLES = ["TG", "Warden", "HOD", "Dean", "Director", "Admin"];

export const CATEGORY_AUTHORITY_MAP = {
    Hostel: "Warden",
    Classroom: "TG",
    Faculty: "HOD",
    Lab: "HOD",
    Academic: "HOD",
    Infrastructure: "HOD",
    Safety: "Dean",
    Library: "Admin",
    WiFi: "Admin",
    Canteen: "Admin",
    Transport: "Admin",
    Other: "Admin"
};

export const COMPLAINT_TYPES = {
    Hostel: [
        "Room Maintenance & Furniture",
        "Water Supply / Plumbing",
        "Electricity / Fan / AC",
        "Mess Food Quality & Hygiene",
        "Cleanliness & Housekeeping",
        "Hostel Security / Entry Issue"
    ],
    Classroom: [
        "Projector / Smartboard Not Working",
        "Seating / Desks Damaged",
        "Lighting / Fan / Ventilation",
        "Cleanliness & Maintenance",
        "Timetable / Room Clash"
    ],
    Faculty: [
        "Syllabus Completion Delay",
        "Attendance Discrepancy",
        "Teaching & Course Delivery",
        "Evaluation / Marks Clarification",
        "Faculty Conduct"
    ],
    Lab: [
        "PC / Hardware Malfunction",
        "Required Software Missing",
        "Lab Equipment / Instruments Faulty",
        "Network / LAN Down in Lab",
        "Lab Safety Concern"
    ],
    Academic: [
        "Exam Form / Admit Card Issue",
        "Internal Assessment Marks",
        "Assignment / Project Submission",
        "Scholarship / Bonafide Certificate",
        "Course Registration"
    ],
    Infrastructure: [
        "Washroom Hygiene / Repair",
        "Drinking Water Cooler Issue",
        "Elevator / Staircase Repair",
        "Campus Roads / Parking",
        "Building Electrical / Civil Repair"
    ],
    Safety: [
        "Ragging / Harassment Report",
        "Emergency Medical / First Aid",
        "Unauthorized Campus Entry",
        "CCTV / Streetlight Blind Spot",
        "Fire / Electrical Hazard"
    ],
    Library: [
        "Book / Journal Unavailability",
        "Reading Hall Seating / Noise",
        "Library Portal / Fine Issue",
        "Digital Library Access"
    ],
    WiFi: [
        "No Internet Connectivity",
        "Slow Speed / Frequent Drops",
        "Campus Wi-Fi Login Failure",
        "Router / Access Point Down"
    ],
    Canteen: [
        "Food Hygiene & Quality",
        "Overpricing / Billing Issue",
        "Seating & Cleanliness",
        "Drinking Water Availability"
    ],
    Transport: [
        "College Bus Delay / Route Change",
        "Bus Condition / AC / Seating",
        "Bus Pass / Fee Issue",
        "Driver / Conductor Conduct"
    ],
    Other: [
        "ID Card / Document Issue",
        "Sports & Extracurricular Facilities",
        "General Administrative Query",
        "Other Campus Issue"
    ]
};

export const ESCALATION_CHAIN = {
    TG: "HOD",
    Warden: "HOD",
    HOD: "Dean",
    Dean: "Director"
};

/**
 * Escapes HTML special characters to strictly prevent Stored XSS.
 */
export function escapeHTML(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

/**
 * Formats ISO string, Firestore-like timestamp, or Date safely.
 */
export function formatDateTime(input) {
    if (!input) return "—";
    let dateObj;
    if (typeof input?.toDate === "function") {
        dateObj = input.toDate();
    } else if (typeof input?.toMillis === "function") {
        dateObj = new Date(input.toMillis());
    } else {
        dateObj = new Date(input);
    }

    if (Number.isNaN(dateObj.getTime())) return "—";

    return dateObj.toLocaleString("en-IN", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

export function getStatusBadgeClass(status) {
    const map = {
        Pending: "badge-pending",
        Accepted: "badge-accepted",
        Forwarded: "badge-forwarded",
        Escalated: "badge-escalated",
        Resolved: "badge-resolved",
        Rejected: "badge-rejected",
        Reopened: "badge-reopened"
    };
    return map[status] || "badge-default";
}

export function getPriorityBadgeClass(priority) {
    const map = {
        High: "priority-high",
        Medium: "priority-medium",
        Low: "priority-low"
    };
    return map[priority] || "priority-medium";
}

/**
 * Displays a non-blocking accessible toast notification.
 */
export function showToast(message, type = "info") {
    if (typeof document === "undefined") return;
    let container = document.querySelector(".toast-container");
    if (!container) {
        container = document.createElement("div");
        container.className = "toast-container";
        container.setAttribute("aria-live", "polite");
        document.body.appendChild(container);
    }

    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.textContent = String(message || "");
    container.appendChild(toast);

    setTimeout(() => {
        toast.classList.add("toast-fade-out");
        setTimeout(() => toast.remove(), 320);
    }, 3400);
}

/**
 * Accessible, keyboard-friendly HTML modal dialog replacing native prompt/confirm.
 * Collects all form field values by `name` and `id` into `result.data`.
 */
export function showModal({
    title = "Confirm Action",
    bodyHtml = "",
    confirmText = "Confirm",
    cancelText = "Cancel",
    confirmClass = "btn-primary"
} = {}) {
    return new Promise((resolve) => {
        const prevActive = document.activeElement;
        const overlay = document.createElement("div");
        overlay.className = "modal-overlay";
        overlay.setAttribute("role", "dialog");
        overlay.setAttribute("aria-modal", "true");

        overlay.innerHTML = `
            <div class="modal-dialog">
                <div class="modal-header">
                    <h3>${escapeHTML(title)}</h3>
                    <button type="button" class="modal-close-btn" aria-label="Close modal">&times;</button>
                </div>
                <form id="__wccModalForm" novalidate>
                    <div class="modal-body">${bodyHtml}</div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-outline modal-cancel-btn">${escapeHTML(cancelText)}</button>
                        <button type="submit" class="btn ${escapeHTML(confirmClass)} modal-confirm-btn">${escapeHTML(confirmText)}</button>
                    </div>
                </form>
            </div>
        `;

        document.body.appendChild(overlay);

        const form = overlay.querySelector("#__wccModalForm");
        const closeBtn = overlay.querySelector(".modal-close-btn");
        const cancelBtn = overlay.querySelector(".modal-cancel-btn");
        const firstInput = overlay.querySelector("input, select, textarea, .modal-confirm-btn");

        const cleanup = (confirmed, data = {}) => {
            document.removeEventListener("keydown", onKeyDown);
            overlay.remove();
            if (prevActive && typeof prevActive.focus === "function") {
                prevActive.focus();
            }
            resolve({ confirmed, data });
        };

        const onKeyDown = (e) => {
            if (e.key === "Escape") {
                e.preventDefault();
                cleanup(false);
            }
        };

        document.addEventListener("keydown", onKeyDown);
        closeBtn.addEventListener("click", () => cleanup(false));
        cancelBtn.addEventListener("click", () => cleanup(false));
        overlay.addEventListener("click", (e) => {
            if (e.target === overlay) cleanup(false);
        });

        form.addEventListener("submit", (e) => {
            e.preventDefault();
            const data = {};
            form.querySelectorAll("input, select, textarea").forEach((el) => {
                const val = el.type === "checkbox" ? el.checked : el.value;
                if (el.name) data[el.name] = val;
                if (el.id) data[el.id] = val;
            });
            cleanup(true, data);
        });

        if (firstInput) {
            setTimeout(() => firstInput.focus(), 20);
        }
    });
}

/**
 * Exports filtered or full grievances list to a clean RFC-4180 CSV file.
 */
export function exportComplaintsToCSV(complaints, filenamePrefix = "campus-care-grievances") {
    const headers = [
        "Complaint ID",
        "Student Name",
        "Student Email",
        "Department",
        "Category",
        "Type",
        "Location",
        "Priority",
        "Status",
        "Assigned Authority",
        "Created At",
        "Rating",
        "Description"
    ];

    const escapeCsv = (val) => {
        const s = String(val ?? "").replace(/\r?\n/g, " ");
        return `"${s.replace(/"/g, '""')}"`;
    };

    const rows = (complaints || []).map((c) => [
        c.id,
        c.studentName,
        c.studentEmail,
        c.department,
        c.category,
        c.type,
        c.location,
        c.priority,
        c.status,
        c.currentAssignee,
        formatDateTime(c.createdAt),
        c.rating || "",
        c.description
    ].map(escapeCsv).join(","));

    const csvContent = [headers.map(escapeCsv).join(","), ...rows].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${filenamePrefix}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}
