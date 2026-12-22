use crate::win32_media::hmac_sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignalingPeer {
    pub ipv6: String,
    pub ipv4: String,
    pub port: u16,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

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
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Signaling GET error: {e}"))?;
    let parsed: SignalingResponse = resp
        .json()
        .await
        .map_err(|e| format!("Signaling JSON parse error: {e}"))?;
    Ok(parsed.room.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_room_id_deterministic() {
        let a = room_id_from_token("tok123");
        let b = room_id_from_token("tok123");
        let c = room_id_from_token("tok124");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
