/**
 * AWS Serverless & Local Parity Configuration
 *
 * Deployment modes:
 * 1. "aws-api": Uses a deployed AWS API Gateway URL (set window.WCC_AWS_API_URL or localStorage "wcc_aws_api_url").
 * 2. "local-server": Uses the built-in Node.js AWS-parity REST API (/api/*).
 * 3. "browser-demo": Automatic fallback to browser localStorage if no API server is reachable (e.g. static S3/GitHub Pages).
 */

export const AWS_CONFIG = {
    region: "ap-south-1",
    stackName: "winter-campus-care-prod",
    apiBaseUrl: (typeof window !== "undefined" && (window.WCC_AWS_API_URL || localStorage.getItem("wcc_aws_api_url"))) || "",
    s3BucketHint: "winter-campus-care-proof-media",
    cognitoUserPoolHint: "ap-south-1_CampusCarePool"
};

let cachedModePromise = null;

export async function resolveBackendMode() {
    if (AWS_CONFIG.apiBaseUrl) {
        return { mode: "aws-api", baseUrl: AWS_CONFIG.apiBaseUrl.replace(/\/$/, "") };
    }

    if (typeof window === "undefined" || window.location.protocol === "file:") {
        return { mode: "browser-demo", baseUrl: "" };
    }

    if (!cachedModePromise) {
        cachedModePromise = (async () => {
            try {
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), 2000);
                const res = await fetch("/api/health", {
                    method: "GET",
                    cache: "no-store",
                    signal: controller.signal
                });
                clearTimeout(timer);
                if (res.ok) {
                    const data = await res.json();
                    if (data && data.ok) {
                        return { mode: "local-server", baseUrl: "" };
                    }
                }
            } catch {
                // Static host without API server: use browser-demo fallback
            }
            return { mode: "browser-demo", baseUrl: "" };
        })();
    }

    return cachedModePromise;
}
