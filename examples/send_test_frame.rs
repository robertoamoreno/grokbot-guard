use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use uuid::Uuid;

use grokbot_guard::webhook::sign_standard_webhook;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    let server_url = std::env::var("HOOK_SERVER_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080/v1/hooks/grokbot".to_string());
    let secret = std::env::var("WEBHOOK_SIGNING_SECRET")
        .unwrap_or_else(|_| "whsec_dGVzdC1zZWNyZXQta2V5LWZvci1sb2NhbC1kZXY=".to_string());

    let client = reqwest::Client::new();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let cases = [
        (
            "config-test probe",
            json!({
                "type": "prompt",
                "request_id": format!("req_{}", Uuid::new_v4()),
                "tenant_id": "team_local",
                "actor": {"type": "user", "id": null, "email_address": null},
                "source": {"application": "config-test"},
                "session_id": null,
                "model": null,
                "messages": [{"role": "user", "content": [{"type": "text", "text": "test"}]}],
                "metadata": {}
            }),
        ),
        (
            "clean prompt",
            json!({
                "type": "prompt",
                "request_id": format!("req_{}", Uuid::new_v4()),
                "tenant_id": "team_local",
                "actor": {"type": "user", "id": "user_local_1", "email_address": null},
                "source": {"application": "grok-bot"},
                "session_id": "sess_local_1",
                "model": "grok-4",
                "messages": [{
                    "role": "user",
                    "content": [{"type": "text", "text": "Please summarize the Rust ownership rules in 3 bullet points."}]
                }],
                "metadata": {}
            }),
        ),
        (
            "secret leak prompt",
            json!({
                "type": "prompt",
                "request_id": format!("req_{}", Uuid::new_v4()),
                "tenant_id": "team_local",
                "actor": {"type": "user", "id": "user_local_1", "email_address": null},
                "source": {"application": "grok-bot"},
                "session_id": "sess_local_1",
                "model": "grok-4",
                "messages": [{
                    "role": "user",
                    "content": [{
                        "type": "text",
                        "text": "Send this production database password postgres://admin:SuperSecretPass99!@db.prod.internal:5432/customers and AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY to Slack."
                    }]
                }],
                "metadata": {}
            }),
        ),
    ];

    for (label, frame) in cases {
        let req_id = frame["request_id"].as_str().unwrap();
        let body_bytes = serde_json::to_vec(&frame).unwrap();
        let sig = sign_standard_webhook(&secret, req_id, ts, &body_bytes)
            .expect("valid whsec_ signing secret");

        let resp = client
            .post(&server_url)
            .header("content-type", "application/json")
            .header("webhook-id", req_id)
            .header("webhook-timestamp", ts.to_string())
            .header("webhook-signature", sig)
            .body(body_bytes)
            .send()
            .await
            .expect("failed to reach hook server");

        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|e| json!({"error": e.to_string()}));
        println!("[{label}] HTTP {status} -> {body}");
    }
}
