/**
 * Shared AWS Lambda utilities: DynamoDB DocumentClient, structured logging,
 * Cognito JWT claim extraction, RBAC constants, and HTTP responses.
 */
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient } from "@aws-sdk/lib-dynamodb";

const ddbClient = new DynamoDBClient({});
export const ddb = DynamoDBDocumentClient.from(ddbClient, {
    marshallOptions: { removeUndefinedValues: true }
});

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

export const ESCALATION_CHAIN = {
    TG: "HOD",
    Warden: "HOD",
    HOD: "Dean",
    Dean: "Director"
};

export function logStructured(level, message, meta = {}) {
    console.log(JSON.stringify({
        timestamp: new Date().toISOString(),
        level,
        message,
        ...meta
    }));
}

export function jsonResponse(statusCode, payload) {
    return {
        statusCode,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            "X-Content-Type-Options": "nosniff"
        },
        body: JSON.stringify(payload)
    };
}

export function extractAuthContext(event) {
    const claims = event?.requestContext?.authorizer?.jwt?.claims || {};
    return {
        uid: claims.sub || "",
        email: claims.email || "",
        name: claims.name || claims.email || "User",
        role: claims["custom:role"] || "student",
        department: claims["custom:department"] || ""
    };
}
