/**
 * AWS Lambda: Pre-Signed Amazon S3 Upload URL Generator (<= 25MB images/videos)
 */
import path from "node:path";
import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { extractAuthContext, jsonResponse, logStructured } from "./common.mjs";

const s3 = new S3Client({});
const PROOF_BUCKET = process.env.PROOF_BUCKET;
const MAX_BYTES = 25 * 1024 * 1024;

export const handler = async (event) => {
    const auth = extractAuthContext(event);
    if (!auth.uid) return jsonResponse(401, { message: "Unauthorized" });

    try {
        const body = JSON.parse(event.body || "{}");
        const filename = path.basename(String(body.filename || "proof.bin")).replace(/[^a-zA-Z0-9._-]/g, "_");
        const contentType = String(body.contentType || "");
        const size = Number(body.size || 0);

        if (!/^image\/|^video\//.test(contentType)) {
            return jsonResponse(400, { message: "Only image or video media proofs are permitted." });
        }
        if (size <= 0 || size > MAX_BYTES) {
            return jsonResponse(400, { message: "File size must be between 1 byte and 25MB." });
        }

        const key = `complaints/${auth.uid}/${Date.now()}_${filename}`;
        const command = new PutObjectCommand({
            Bucket: PROOF_BUCKET,
            Key: key,
            ContentType: contentType
        });

        const uploadUrl = await getSignedUrl(s3, command, { expiresIn: 300 });
        logStructured("INFO", "Generated S3 pre-signed URL", { uid: auth.uid, key });

        return jsonResponse(200, {
            uploadUrl,
            objectKey: key,
            publicUrl: `https://${PROOF_BUCKET}.s3.amazonaws.com/${key}`
        });
    } catch (err) {
        logStructured("ERROR", "Presign error", { error: err.message });
        return jsonResponse(500, { message: "Failed to generate upload URL" });
    }
};
