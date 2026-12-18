/**
 * AWS Lambda (EventBridge Hourly Cron): 24h SLA Auto-Escalation Engine + SNS Alerts
 */
import crypto from "node:crypto";
import { PutCommand, ScanCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { PublishCommand, SNSClient } from "@aws-sdk/client-sns";
import { ddb, ESCALATION_CHAIN, logStructured } from "./common.mjs";

const sns = new SNSClient({});
const COMPLAINTS_TABLE = process.env.COMPLAINTS_TABLE;
const NOTIFICATIONS_TABLE = process.env.NOTIFICATIONS_TABLE;
const ESCALATION_TOPIC_ARN = process.env.ESCALATION_TOPIC_ARN;
const SLA_HOURS = 24;

export const handler = async () => {
    const cutoffMs = Date.now() - SLA_HOURS * 60 * 60 * 1000;
    const scanRes = await ddb.send(new ScanCommand({
        TableName: COMPLAINTS_TABLE,
        FilterExpression: "#s IN (:p, :f, :r)",
        ExpressionAttributeNames: { "#s": "status" },
        ExpressionAttributeValues: { ":p": "Pending", ":f": "Forwarded", ":r": "Reopened" }
    }));

    let escalatedCount = 0;

    for (const c of scanRes.Items || []) {
        const createdMs = new Date(c.createdAt || 0).getTime();
        if (!createdMs || createdMs > cutoffMs) continue;

        const nextRole = ESCALATION_CHAIN[c.currentAssignee];
        if (!nextRole) continue;

        const prevRole = c.currentAssignee;
        const nowIso = new Date().toISOString();
        const entry = {
            action: "Auto-Escalated",
            byRole: "EventBridge SLA Engine",
            comment: `Pending > ${SLA_HOURS}h with ${prevRole}. Escalated to ${nextRole}.`,
            timestamp: nowIso
        };

        await ddb.send(new UpdateCommand({
            TableName: COMPLAINTS_TABLE,
            Key: { complaintId: c.complaintId },
            UpdateExpression: "SET #s = :s, currentAssignee = :a, updatedAt = :u, history = list_append(history, :h)",
            ExpressionAttributeNames: { "#s": "status" },
            ExpressionAttributeValues: { ":s": "Escalated", ":a": nextRole, ":u": nowIso, ":h": [entry] }
        }));

        await ddb.send(new PutCommand({
            TableName: NOTIFICATIONS_TABLE,
            Item: {
                notificationId: `notif_${crypto.randomUUID()}`,
                toRole: nextRole,
                title: `SLA Escalation (${c.id})`,
                message: `${c.id} exceeded ${SLA_HOURS}h SLA under ${prevRole} and was escalated to ${nextRole}.`,
                complaintId: c.complaintId,
                read: false,
                createdAt: nowIso
            }
        }));

        if (ESCALATION_TOPIC_ARN) {
            await sns.send(new PublishCommand({
                TopicArn: ESCALATION_TOPIC_ARN,
                Subject: `SLA Escalation: ${c.id} -> ${nextRole}`,
                Message: `Grievance ${c.id} (${c.category}) escalated from ${prevRole} to ${nextRole} after exceeding ${SLA_HOURS}h SLA.`
            }));
        }

        escalatedCount++;
    }

    logStructured("INFO", "Hourly SLA sweep completed", { escalatedCount });
    return { escalatedCount };
};
