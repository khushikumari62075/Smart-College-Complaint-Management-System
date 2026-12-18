/**
 * AWS Lambda: Complaints CRUD, Atomic ID Generation & RBAC Lifecycle Transitions
 */
import crypto from "node:crypto";
import { GetCommand, PutCommand, QueryCommand, ScanCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { SNSClient, PublishCommand } from "@aws-sdk/client-sns";
import {
    AUTHORITY_ROLES,
    CATEGORY_AUTHORITY_MAP,
    ddb,
    extractAuthContext,
    jsonResponse,
    logStructured
} from "./common.mjs";

const sns = new SNSClient({});
const COMPLAINTS_TABLE = process.env.COMPLAINTS_TABLE;
const COUNTERS_TABLE = process.env.COUNTERS_TABLE;
const NOTIFICATIONS_TABLE = process.env.NOTIFICATIONS_TABLE;
const ESCALATION_TOPIC_ARN = process.env.ESCALATION_TOPIC_ARN;

async function generateAtomicComplaintCode() {
    const year = String(new Date().getFullYear());
    const res = await ddb.send(new UpdateCommand({
        TableName: COUNTERS_TABLE,
        Key: { counterKey: `complaints_${year}` },
        UpdateExpression: "ADD seq :inc",
        ExpressionAttributeValues: { ":inc": 1 },
        ReturnValues: "UPDATED_NEW"
    }));
    const seq = res.Attributes?.seq || 1;
    return `CMP-${year}-${String(seq).padStart(4, "0")}`;
}

async function putNotification({ toUid, toRole, title, message, complaintId }) {
    await ddb.send(new PutCommand({
        TableName: NOTIFICATIONS_TABLE,
        Item: {
            notificationId: `notif_${crypto.randomUUID()}`,
            toUid: toUid || undefined,
            toRole: toRole || undefined,
            title,
            message,
            complaintId,
            read: false,
            createdAt: new Date().toISOString()
        }
    }));
}

export const handler = async (event) => {
    const method = event?.requestContext?.http?.method || "GET";
    const auth = extractAuthContext(event);
    if (!auth.uid) {
        return jsonResponse(401, { message: "Unauthorized" });
    }

    try {
        if (method === "GET") {
            let items = [];
            if (auth.role === "student") {
                const res = await ddb.send(new QueryCommand({
                    TableName: COMPLAINTS_TABLE,
                    IndexName: "studentUid-createdAt-index",
                    KeyConditionExpression: "studentUid = :uid",
                    ExpressionAttributeValues: { ":uid": auth.uid },
                    ScanIndexForward: false
                }));
                items = res.Items || [];
            } else if (auth.role === "Admin") {
                const res = await ddb.send(new ScanCommand({ TableName: COMPLAINTS_TABLE }));
                items = (res.Items || []).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
            } else {
                const res = await ddb.send(new QueryCommand({
                    TableName: COMPLAINTS_TABLE,
                    IndexName: "currentAssignee-createdAt-index",
                    KeyConditionExpression: "currentAssignee = :role",
                    ExpressionAttributeValues: { ":role": auth.role },
                    ScanIndexForward: false
                }));
                items = res.Items || [];
            }
            return jsonResponse(200, { complaints: items, escalatedCount: 0 });
        }

        if (method === "POST") {
            if (auth.role !== "student" && auth.role !== "Admin") {
                return jsonResponse(403, { message: "Only students can lodge complaints." });
            }
            const body = JSON.parse(event.body || "{}");
            const { category, type, location, description, priority = "Medium", proofUrl = "" } = body;
            if (!category || !type || !location || !description) {
                return jsonResponse(400, { message: "Missing required fields." });
            }

            const complaintId = crypto.randomUUID();
            const code = await generateAtomicComplaintCode();
            const authority = CATEGORY_AUTHORITY_MAP[category] || "Admin";
            const nowIso = new Date().toISOString();

            const item = {
                complaintId,
                firestoreId: complaintId,
                id: code,
                studentUid: auth.uid,
                studentName: auth.name,
                studentEmail: auth.email,
                department: auth.department,
                category,
                type,
                location,
                description,
                priority: ["Low", "Medium", "High"].includes(priority) ? priority : "Medium",
                status: "Pending",
                currentAssignee: authority,
                history: [{ action: "Submitted", byRole: "Student", comment: "Complaint registered in system.", timestamp: nowIso }],
                createdAt: nowIso,
                updatedAt: nowIso,
                rating: 0,
                feedback: "",
                proofUrl
            };

            await ddb.send(new PutCommand({ TableName: COMPLAINTS_TABLE, Item: item }));
            await putNotification({
                toUid: auth.uid,
                title: `Complaint Filed (${code})`,
                message: `Your grievance in ${category} has been assigned to ${authority}.`,
                complaintId
            });
            await putNotification({
                toRole: authority,
                title: `New Grievance Assigned (${code})`,
                message: `${item.priority} priority ${category} grievance at ${location}.`,
                complaintId
            });

            if (category === "Safety" && ESCALATION_TOPIC_ARN) {
                await sns.send(new PublishCommand({
                    TopicArn: ESCALATION_TOPIC_ARN,
                    Subject: `[URGENT] Safety Grievance ${code}`,
                    Message: `Safety complaint ${code} filed at ${location}. Assigned to ${authority}.`
                }));
            }

            logStructured("INFO", "Complaint created", { code, category, authority, uid: auth.uid });
            return jsonResponse(201, { complaint: item });
        }

        if (method === "PATCH") {
            const complaintId = event?.pathParameters?.id;
            const body = JSON.parse(event.body || "{}");
            const existing = await ddb.send(new GetCommand({ TableName: COMPLAINTS_TABLE, Key: { complaintId } }));
            const c = existing.Item;
            if (!c) return jsonResponse(404, { message: "Complaint not found." });

            const isOwner = c.studentUid === auth.uid;
            const isAuthority = AUTHORITY_ROLES.includes(auth.role) && (c.currentAssignee === auth.role || auth.role === "Admin");
            const nowIso = new Date().toISOString();

            if (body.action === "rate") {
                if (!isOwner || c.status !== "Resolved") return jsonResponse(403, { message: "Forbidden." });
                await ddb.send(new UpdateCommand({
                    TableName: COMPLAINTS_TABLE,
                    Key: { complaintId },
                    UpdateExpression: "SET rating = :r, feedback = :f, updatedAt = :u",
                    ExpressionAttributeValues: { ":r": Number(body.rating), ":f": body.feedback || "", ":u": nowIso }
                }));
                return jsonResponse(200, { ok: true });
            }

            if (!isAuthority && !(isOwner && body.action === "reopen" && c.status === "Resolved")) {
                return jsonResponse(403, { message: "Forbidden." });
            }

            const statusMap = {
                accept: "Accepted",
                reject: "Rejected",
                forward: "Forwarded",
                resolve: "Resolved",
                reopen: "Reopened"
            };
            const nextStatus = statusMap[body.action] || c.status;
            const nextAssignee = ["forward", "reassign"].includes(body.action) && AUTHORITY_ROLES.includes(body.targetRole)
                ? body.targetRole
                : c.currentAssignee;
            const entry = {
                action: body.action,
                byRole: auth.role === "student" ? "Student" : auth.role,
                comment: body.comment || "",
                timestamp: nowIso
            };

            await ddb.send(new UpdateCommand({
                TableName: COMPLAINTS_TABLE,
                Key: { complaintId },
                UpdateExpression: "SET #s = :s, currentAssignee = :a, updatedAt = :u, history = list_append(history, :h)",
                ExpressionAttributeNames: { "#s": "status" },
                ExpressionAttributeValues: { ":s": nextStatus, ":a": nextAssignee, ":u": nowIso, ":h": [entry] }
            }));

            return jsonResponse(200, { ok: true, status: nextStatus, currentAssignee: nextAssignee });
        }

        return jsonResponse(405, { message: "Method Not Allowed" });
    } catch (err) {
        logStructured("ERROR", "Complaints handler failure", { error: err.message });
        return jsonResponse(500, { message: "Internal Server Error" });
    }
};
