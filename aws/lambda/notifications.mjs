/**
 * AWS Lambda: Notifications Query & Mark-as-Read
 */
import { QueryCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { ddb, extractAuthContext, jsonResponse, logStructured } from "./common.mjs";

const NOTIFICATIONS_TABLE = process.env.NOTIFICATIONS_TABLE;

async function fetchUserNotifications(auth) {
    const byUid = await ddb.send(new QueryCommand({
        TableName: NOTIFICATIONS_TABLE,
        IndexName: "toUid-createdAt-index",
        KeyConditionExpression: "toUid = :uid",
        ExpressionAttributeValues: { ":uid": auth.uid },
        ScanIndexForward: false
    }));

    let roleItems = [];
    if (auth.role !== "student") {
        const byRole = await ddb.send(new QueryCommand({
            TableName: NOTIFICATIONS_TABLE,
            IndexName: "toRole-createdAt-index",
            KeyConditionExpression: "toRole = :role",
            ExpressionAttributeValues: { ":role": auth.role },
            ScanIndexForward: false
        }));
        roleItems = byRole.Items || [];
    }

    const merged = [...(byUid.Items || []), ...roleItems];
    merged.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return merged;
}

export const handler = async (event) => {
    const method = event?.requestContext?.http?.method || "GET";
    const path = event?.rawPath || "";
    const auth = extractAuthContext(event);
    if (!auth.uid) return jsonResponse(401, { message: "Unauthorized" });

    try {
        if (method === "GET") {
            const notifications = await fetchUserNotifications(auth);
            const unreadCount = notifications.filter((n) => !n.read).length;
            return jsonResponse(200, { notifications, unreadCount });
        }

        if (method === "POST" && path.endsWith("/read-all")) {
            const notifications = await fetchUserNotifications(auth);
            const unread = notifications.filter((n) => !n.read);
            await Promise.all(unread.map((n) => ddb.send(new UpdateCommand({
                TableName: NOTIFICATIONS_TABLE,
                Key: { notificationId: n.notificationId },
                UpdateExpression: "SET #r = :t",
                ExpressionAttributeNames: { "#r": "read" },
                ExpressionAttributeValues: { ":t": true }
            }))));
            return jsonResponse(200, { ok: true, updated: unread.length });
        }

        if (method === "PATCH") {
            const notificationId = event?.pathParameters?.id;
            await ddb.send(new UpdateCommand({
                TableName: NOTIFICATIONS_TABLE,
                Key: { notificationId },
                UpdateExpression: "SET #r = :t",
                ExpressionAttributeNames: { "#r": "read" },
                ExpressionAttributeValues: { ":t": true }
            }));
            return jsonResponse(200, { ok: true });
        }

        return jsonResponse(405, { message: "Method Not Allowed" });
    } catch (err) {
        logStructured("ERROR", "Notifications handler failure", { error: err.message });
        return jsonResponse(500, { message: "Internal Server Error" });
    }
};
