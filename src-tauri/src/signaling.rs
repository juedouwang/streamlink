use crate::win32_media::hmac_sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SignalingPeer {
    pub ipv6: String,
    pub ipv4: String,
    pub port: u16,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SignalingRoom {
    pub host: Option<SignalingPeer>,
    pub client: Option<SignalingPeer>,
}

#[derive(Debug, Deserialize)]
struct SignalingResponse {
    ok: bool,
    room: Option<SignalingRoom>,
}

pub fn room_id_from_token(sync_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"sl-room:");
    h.update(sync_token.as_bytes());
    hex::encode(h.finalize())
}

fn build_signaling_client(url_base: &str, timeout: Duration) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    let lower = url_base.to_ascii_lowercase();
    if lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
    {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

pub async fn publish_and_fetch_room(
    base_url: &str,
    sync_token: &str,
    role: &str,
    ipv6: &str,
    ipv4: &str,
    port: u16,
) -> Result<SignalingRoom, String> {
    let url_base = base_url.trim().trim_end_matches('/');
    if url_base.is_empty() || sync_token.is_empty() {
        return Err("Signaling URL or token empty".to_string());
    }
    let room_id = room_id_from_token(sync_token);
    let url = format!("{url_base}/room/{room_id}");
    let body = serde_json::json!({
        "role": if role == "host" { "host" } else { "client" },
        "ipv6": ipv6,
        "ipv4": ipv4,
        "port": port,
    })
    .to_string();
    let sig = hmac_sha256_hex(room_id.as_bytes(), body.as_bytes());

    let client = build_signaling_client(url_base, Duration::from_secs(6))?;

    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-SL-Sig", sig)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Signaling POST error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Signaling HTTP {}", resp.status()));
    }
    let parsed: SignalingResponse = resp
        .json()
        .await
        .map_err(|e| format!("Signaling JSON parse error: {e}"))?;
    if !parsed.ok {
        return Err("Signaling returned ok=false".to_string());
    }
    Ok(parsed.room.unwrap_or_default())
}

#[allow(dead_code)]
pub async fn fetch_room(base_url: &str, sync_token: &str) -> Result<SignalingRoom, String> {
    let url_base = base_url.trim().trim_end_matches('/');
    if url_base.is_empty() || sync_token.is_empty() {
        return Err("Signaling URL or token empty".to_string());
    }
    let room_id = room_id_from_token(sync_token);
    let url = format!("{url_base}/room/{room_id}");
    let client = build_signaling_client(url_base, Duration::from_secs(5))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Signaling GET error: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Signaling HTTP {}", resp.status()));
    }
    let parsed: SignalingResponse = resp
        .json()
        .await
        .map_err(|e| format!("Signaling JSON parse error: {e}"))?;
    if !parsed.ok {
        return Err("Signaling returned ok=false".to_string());
    }
    Ok(parsed.room.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Mutex;

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: String,
    }

    async fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.expect("read headers");
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let header_text = String::from_utf8(buf[..header_end].to_vec()).expect("utf8 headers");
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut req_parts = request_line.split_whitespace();
        let method = req_parts.next().expect("method").to_string();
        let path = req_parts.next().expect("path").to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "unexpected EOF in body");
            buf.extend_from_slice(&chunk[..n]);
        }

        let body = String::from_utf8(buf[header_end..header_end + content_len].to_vec())
            .expect("utf8 body");
        CapturedRequest {
            method,
            path,
            headers,
            body,
        }
    }

    async fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .expect("write response");
        let _ = stream.shutdown().await;
    }

    #[test]
    fn test_room_id_deterministic() {
        let a = room_id_from_token("tok123");
        let b = room_id_from_token("tok123");
        let c = room_id_from_token("tok124");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[tokio::test]
    async fn test_publish_and_fetch_room_local_http_protocol() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}/");

        let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);

        let server_task = tokio::spawn(async move {
            let mut rooms: HashMap<String, serde_json::Map<String, serde_json::Value>> =
                HashMap::new();

            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let req = read_http_request(&mut stream).await;
                captured_srv.lock().await.push(req.clone());

                let Some(room_id) = req.path.strip_prefix("/room/") else {
                    write_http_json(&mut stream, "404 Not Found", r#"{"ok":false}"#).await;
                    continue;
                };

                if req.method == "POST" {
                    let expected_sig =
                        hmac_sha256_hex(room_id.as_bytes(), req.body.as_bytes());
                    let got_sig = req
                        .headers
                        .get("x-sl-sig")
                        .map(|s| s.as_str())
                        .unwrap_or("");
                    if !got_sig.eq_ignore_ascii_case(&expected_sig) {
                        write_http_json(&mut stream, "403 Forbidden", r#"{"ok":false}"#).await;
                        continue;
                    }
                    let parsed: serde_json::Value =
                        serde_json::from_str(&req.body).expect("valid json payload");
                    let role = if parsed.get("role").and_then(|v| v.as_str()) == Some("host") {
                        "host"
                    } else {
                        "client"
                    };
                    let entry = rooms.entry(room_id.to_string()).or_default();
                    entry.insert(
                        role.to_string(),
                        serde_json::json!({
                            "ipv6": parsed.get("ipv6").and_then(|v| v.as_str()).unwrap_or(""),
                            "ipv4": parsed.get("ipv4").and_then(|v| v.as_str()).unwrap_or(""),
                            "port": parsed.get("port").and_then(|v| v.as_u64()).unwrap_or(51820),
                            "ts": 1_700_000_000_000u64,
                        }),
                    );
                    let resp_body = serde_json::json!({
                        "ok": true,
                        "room": entry,
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &resp_body).await;
                } else if req.method == "GET" {
                    let room_val = rooms
                        .get(room_id)
                        .cloned()
                        .map(serde_json::Value::Object)
                        .unwrap_or_else(|| serde_json::json!({}));
                    let resp_body = serde_json::json!({
                        "ok": true,
                        "room": room_val,
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &resp_body).await;
                } else {
                    write_http_json(&mut stream, "405 Method Not Allowed", r#"{"ok":false}"#)
                        .await;
                }
            }
        });

        let token = "test-sync-token-abc123";
        let expected_room_id = room_id_from_token(token);
        let expected_path = format!("/room/{expected_room_id}");

        let room1 = publish_and_fetch_room(
            &base_url,
            token,
            "host",
            "2400:3200::1",
            "223.5.5.5",
            51820,
        )
        .await
        .expect("host publish");
        assert_eq!(
            room1.host,
            Some(SignalingPeer {
                ipv6: "2400:3200::1".to_string(),
                ipv4: "223.5.5.5".to_string(),
                port: 51820,
                ts: 1_700_000_000_000,
            })
        );
        assert!(room1.client.is_none());

        let room2 = publish_and_fetch_room(
            &base_url,
            token,
            "client",
            "2408:8207::2",
            "",
            51821,
        )
        .await
        .expect("client publish");
        assert!(room2.host.is_some());
        assert_eq!(
            room2.client,
            Some(SignalingPeer {
                ipv6: "2408:8207::2".to_string(),
                ipv4: String::new(),
                port: 51821,
                ts: 1_700_000_000_000,
            })
        );

        let room3 = fetch_room(&base_url, token).await.expect("fetch_room");
        assert_eq!(room3, room2);

        server_task.await.expect("server task");

        let reqs = captured.lock().await;
        assert_eq!(reqs.len(), 3);

        // Verify POST #1 wire contract against worker.js expectations
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path, expected_path);
        assert_eq!(
            reqs[0].headers.get("content-type").map(|s| s.as_str()),
            Some("application/json")
        );
        let expected_sig_0 =
            hmac_sha256_hex(expected_room_id.as_bytes(), reqs[0].body.as_bytes());
        assert_eq!(
            reqs[0].headers.get("x-sl-sig").map(|s| s.as_str()),
            Some(expected_sig_0.as_str())
        );
        let payload_0: serde_json::Value =
            serde_json::from_str(&reqs[0].body).expect("json body 0");
        assert_eq!(
            payload_0,
            serde_json::json!({
                "role": "host",
                "ipv6": "2400:3200::1",
                "ipv4": "223.5.5.5",
                "port": 51820,
            })
        );

        // Verify POST #2 wire contract
        assert_eq!(reqs[1].method, "POST");
        assert_eq!(reqs[1].path, expected_path);
        let expected_sig_1 =
            hmac_sha256_hex(expected_room_id.as_bytes(), reqs[1].body.as_bytes());
        assert_eq!(
            reqs[1].headers.get("x-sl-sig").map(|s| s.as_str()),
            Some(expected_sig_1.as_str())
        );

        // Verify GET #3
        assert_eq!(reqs[2].method, "GET");
        assert_eq!(reqs[2].path, expected_path);
    }

    #[tokio::test]
    async fn test_fetch_room_checks_http_status_and_ok_flag() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}");

        let server_task = tokio::spawn(async move {
            // Request 1: non-2xx HTTP status even with JSON body containing ok:true
            let (mut s1, _) = listener.accept().await.expect("accept 1");
            let _ = read_http_request(&mut s1).await;
            write_http_json(
                &mut s1,
                "500 Internal Server Error",
                r#"{"ok":true,"room":{}}"#,
            )
            .await;

            // Request 2: 200 OK with ok:false
            let (mut s2, _) = listener.accept().await.expect("accept 2");
            let _ = read_http_request(&mut s2).await;
            write_http_json(&mut s2, "200 OK", r#"{"ok":false,"room":{}}"#).await;
        });

        let err_status = fetch_room(&base_url, "tok-err")
            .await
            .expect_err("500 must fail");
        assert!(
            err_status.contains("Signaling HTTP 500"),
            "unexpected error: {err_status}"
        );

        let err_ok = fetch_room(&base_url, "tok-err")
            .await
            .expect_err("ok=false must fail");
        assert!(
            err_ok.contains("ok=false"),
            "unexpected error: {err_ok}"
        );

        assert!(fetch_room("", "tok").await.is_err());
        assert!(publish_and_fetch_room(&base_url, "", "host", "", "", 51820)
            .await
            .is_err());

        server_task.await.expect("server task");
    }
}
