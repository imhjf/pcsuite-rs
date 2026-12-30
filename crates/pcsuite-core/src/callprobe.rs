//! Experimental, session-scoped diagnostic probe for vivo's 通话接力 / 电话接力
//! (`telephone_handoff` / `telecom_hand_off`).
//!
//! Design constraints (from the Phase-1 static RE + Codex interrogate findings):
//! - Rides the ONE shared 10380 control WS via `ControlHandle` (never opens a
//!   second control connection).
//! - Explicit `PC_CONFIG` with `phoneCall:true` is sent on start and its socket
//!   write is verified via the WS ack receipt before reporting success (never
//!   prints a misleading "sent" when only queued/failed).
//! - **Privacy**: never emits raw frames or string field values. Summaries carry
//!   only allowlisted numeric/boolean fields (`callState`, `sim`, `op`,
//!   `remoteOp`, `isMuted`, `keepActiveTime`, `numberMarkType`), switch booleans
//!   under `FunctionSupported.telecom_hand_off`, JSON *key names* (ASCII-filtered),
//!   and string *lengths*. Numbers/locations/names never appear — including in
//!   `tracing` logs written to app.log.
//! - WSS probe on `<port>` (`/telephone_handoff/control`) uses the official
//!   subprotocol-only handshake and sends ONLY heartbeat pings (`id:6`). It never
//!   sends answer/reject/hangup/mute commands and never touches real call state.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::{broadcast::error::RecvError, mpsc, watch};
use tokio::time::timeout;

use pcsuite_net::tls;
use pcsuite_net::ws::{WsClient, WsFrame};

use crate::config;
use crate::session::ControlHandle;

/// Prefix used on the 10381 `/telephone_handoff/control` WSS (Phase-1 confirmed).
pub const HANDOFF_PREFIX: &str = "TELECOM_HANDOFF_EVENT:";

/// Build a PC→phone handoff control message (`action` is fixed 7 on the wire).
pub fn build_handoff_cmd(id: i64, text: &str) -> String {
    let body = json!({ "action": 7, "id": id, "text": text });
    format!("{HANDOFF_PREFIX}{body}")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Filter JSON keys so they cannot carry whitespace, control chars or CJK/PII.
fn clean_key(k: &str) -> Option<String> {
    let s: String = k
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(32)
        .collect();
    (!s.is_empty()).then_some(s)
}

fn sorted_keys(obj: &serde_json::Map<String, Value>, max: usize) -> String {
    let mut keys: Vec<String> = obj.keys().filter_map(|k| clean_key(k)).collect();
    keys.sort();
    keys.truncate(max);
    keys.join(",")
}

/// Non-reversible 32-bit FNV-1a tag so repeated events from the same call
/// session can be correlated in logs WITHOUT printing the raw sessionId.
fn session_tag(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    if s.is_empty() { return None; }
    let mut h: u32 = 0x811c9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    Some(format!("0x{h:08x}/len{}", s.chars().count()))
}

/// Accept ONLY pure-digit strings of <=10 digits (e.g. a `text` carrying a
/// numeric callState), never arbitrary text.
fn safe_numeric_text(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    if !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) {
        Some(s.to_string())
    } else {
        None
    }
}

/// Only numbers, booleans, or pure-digit short numeric strings are permitted
/// into summaries from an allowlisted key.
fn safe_scalar(v: &Value) -> Option<String> {
    if let Some(n) = v.as_i64() {
        return Some(n.to_string());
    }
    if let Some(b) = v.as_bool() {
        return Some(b.to_string());
    }
    if let Some(s) = v.as_str() {
        if !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()) {
            return Some(s.to_string());
        }
    }
    None
}

fn parse_json_obj_after(text: &str, min_pos: usize) -> Option<serde_json::Map<String, Value>> {
    let rel = text.get(min_pos..)?.find('{')?;
    let start = min_pos + rel;
    let mut stream = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
    let v = stream.next()?.ok()?;
    v.as_object().cloned()
}

/// Summarize an incoming 10380 control-WS text frame if relevant to call relay;
/// returns `None` for unrelated frames (notifications, clipboard, keepalive…).
/// Guaranteed to contain no phone number digits or string field values.
pub fn sanitize_control_text(text: &str) -> Option<String> {
    if text.starts_with("FunctionSupported:") {
        let obj = parse_json_obj_after(text, "FunctionSupported:".len())?;
        let keys = sorted_keys(&obj, 50);
        let tc = match obj.get("telecom_hand_off") {
            Some(Value::Object(tc)) => {
                let tc_keys = sorted_keys(tc, 20);
                let mut s = format!("present keys=[{tc_keys}]");
                for sw in ["pc_enable_switch", "mobile_enable_switch"] {
                    if let Some(b) = tc.get(sw).and_then(Value::as_bool) {
                        s.push_str(&format!(" {sw}={b}"));
                    }
                }
                s
            }
            Some(_) => "present(non-object)".to_string(),
            None => "ABSENT".to_string(),
        };
        return Some(format!(
            "FunctionSupported: telecom_hand_off={tc} | top_keys=[{keys}]"
        ));
    }

    if text.starts_with("TELECOM_INFO:") {
        let obj = parse_json_obj_after(text, "TELECOM_INFO:".len())?;
        let keys = sorted_keys(&obj, 50);
        let mut parts = vec!["TELECOM_INFO:".to_string()];
        for f in [
            "callState",
            "sim",
            "op",
            "remoteOp",
            "isMuted",
            "keepActiveTime",
            "numberMarkType",
            "isVideoCall",
        ] {
            if let Some(val) = obj.get(f).and_then(safe_scalar) {
                parts.push(format!("{f}={val}"));
            }
        }
        if let Some(num) = obj.get("number").and_then(Value::as_str) {
            // Length only — zero digits of the caller number.
            parts.push(format!("number_chars={}", num.chars().count()));
        }
        parts.push(format!("keys=[{keys}]"));
        return Some(parts.join(" "));
    }

    if text.starts_with("forward_telecom_message:") {
        let off = "forward_telecom_message:".len();
        let mut s = format!(
            "forward_telecom_message: bytes={} (non-numeric content withheld)",
            text.len()
        );
        if let Some(obj) = parse_json_obj_after(text, off) {
            let keys = sorted_keys(&obj, 20);
            s.push_str(&format!(" keys=[{keys}]"));
            for f in ["id", "action"] {
                if let Some(n) = obj.get(f).and_then(Value::as_i64) {
                    s.push_str(&format!(" {f}={n}"));
                }
            }
            if let Some(num_t) = obj.get("text").and_then(safe_numeric_text) {
                s.push_str(&format!(" text={num_t}"));
            } else if let Some(ts) = obj.get("text").and_then(Value::as_str) {
                s.push_str(&format!(
                    " text_chars={} text_has_ping={}",
                    ts.chars().count(),
                    ts.contains("ping")
                ));
            }
            if let Some(tag) = obj.get("sessionId").and_then(session_tag) {
                s.push_str(&format!(" session_tag={tag}"));
            }
        }
        return Some(s);
    }

    None
}

/// Sanitized summary for a text frame received on the 10381 `/control` WSS.
/// Never includes `text` string content (it can carry caller info or JSON).
pub fn summarize_wss_text(t: &str) -> String {
    let has_ping = t.contains("ping");
    if !t.starts_with(HANDOFF_PREFIX) {
        return format!(
            "wss text bytes={} (non-TELECOM_HANDOFF_EVENT content withheld, has_ping={has_ping})",
            t.len()
        );
    }
    let mut s = format!("wss TELECOM_HANDOFF_EVENT bytes={}", t.len());
    if let Some(obj) = parse_json_obj_after(t, HANDOFF_PREFIX.len()) {
        let keys = sorted_keys(&obj, 10);
        s.push_str(&format!(" keys=[{keys}]"));
        for f in ["action", "id"] {
            if let Some(n) = obj.get(f).and_then(Value::as_i64) {
                s.push_str(&format!(" {f}={n}"));
            }
        }
        if let Some(ts) = obj.get("text").and_then(Value::as_str) {
            let ts_has_ping = ts.contains("ping");
            s.push_str(&format!(
                " text_chars={} text_has_ping={ts_has_ping}",
                ts.chars().count()
            ));
        }
    } else {
        s.push_str(" (json parse failed)");
    }
    s
}

fn status_line_safe(status: &str) -> String {
    status
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(80)
        .collect()
}

/// Run the shared-control-WS subscription probe until `cancel` fires (or the
/// control channel closes). Emits ONLY sanitized lines to `out` and app.log.
pub async fn run_control_probe(
    control: ControlHandle,
    out: mpsc::UnboundedSender<String>,
    mut cancel: watch::Receiver<bool>,
) {
    emit(&out, "control-probe: started (subscribed to shared 10380 WS)");
    // Subscribe before sending so a fast phone reply cannot be missed.
    let mut rx = control.subscribe();

    // Use the shared PC_CONFIG builder (already phoneCall:true, and keeps the
    // verify/notify/clipboard flags consistent with the rest of the session).
    let cfg = pcsuite_proto::verify::pc_config();
    let written = timeout(Duration::from_secs(4), async {
        if let Ok(ack_rx) = control.send_acked(cfg).await {
            ack_rx.await.is_ok()
        } else {
            false
        }
    })
    .await
    .unwrap_or(false);
    if written {
        emit(
            &out,
            "control-probe: PC_CONFIG (phoneCall:true) confirmed written to control WS",
        );
    } else {
        emit(
            &out,
            "control-probe: PC_CONFIG write NOT confirmed (queue/write timeout or channel closed)",
        );
    }

    loop {
        tokio::select! {
            _ = cancel.changed() => {
                emit(&out, "control-probe: stopped by user");
                break;
            }
            r = rx.recv() => {
                match r {
                    Ok(text) => {
                        if let Some(line) = sanitize_control_text(&text) {
                            emit(&out, &line);
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        emit(&out, &format!("control-probe: lagged, skipped {n} frames"));
                    }
                    Err(RecvError::Closed) => {
                        emit(&out, "control-probe: control WS closed");
                        break;
                    }
                }
            }
        }
    }
}

fn emit(out: &mpsc::UnboundedSender<String>, line: &str) {
    // `line` is constructed exclusively from sanitized summaries above.
    tracing::info!(line = %line, "[callprobe]");
    let _ = out.send(line.to_string());
}


async fn send_ping_once(ws: &mut WsClient<crate::wsconn::Tls>) -> std::io::Result<()> {
    let msg = build_handoff_cmd(6, &format!("ping_{}", now_unix_secs()));
    ws.send_text(&msg).await
}

/// Connect to the phone's `/telephone_handoff/control` WSS using ONLY the
/// `v1.hc.vivo.com.cn,<token>` subprotocol (no `token` HTTP headers), then send
/// official-format heartbeat pings and listen for `listen_secs` seconds.
/// Returns sanitized report lines (also mirrored into app.log, sanitized).
pub async fn run_wss_control_probe(
    data_ip: &str,
    port: u16,
    token: &str,
    listen_secs: u64,
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut push = |s: String| {
        tracing::info!(line = %s, "[callprobe]");
        lines.push(s);
    };

    let fut = async {
        let stream = match timeout(Duration::from_secs(5), tls::connect_tls(data_ip, port)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return vec![format!(
                    "wss tcp/tls connect :{port} FAILED: {}",
                    status_line_safe(&format!("{e:#}"))
                )];
            }
            Err(_) => return vec![format!("wss tcp/tls connect :{port} timed out after 5s")],
        };

        let subproto = format!("{},{}", config::SUBPROTOCOL_BASE, token);
        let host = format!("{data_ip}:{port}");
        let path = "/telephone_handoff/control";
        let mut ws: WsClient<crate::wsconn::Tls> = WsClient::new(stream);
        let status = match timeout(
            Duration::from_secs(5),
            ws.upgrade_subprotocol_only(&host, path, &subproto),
        )
        .await
        {
            Ok(Ok(st)) => st,
            Ok(Err(_)) => return vec![format!("wss upgrade :{port}{path} I/O error before 101")],
            Err(_) => return vec![format!("wss upgrade :{port}{path} timed out")],
        };
        if !status.contains(" 101") {
            return vec![format!(
                "wss upgrade rejected: {} (subprotocol-only auth on :{port}{path})",
                status_line_safe(&status)
            )];
        }
        push(format!(
            "wss 101 OK :{port}{path} (subprotocol-only token auth, TLS NoVerify)"
        ));

        match send_ping_once(&mut ws).await {
            Ok(()) => push("wss sent official ping (action=7,id=6,text=ping_<sec>)".into()),
            Err(_) => {
                push("wss failed to send first ping (socket write error)".into());
                return Vec::new();
            }
        }

        let deadline = Instant::now() + Duration::from_secs(listen_secs.max(1));
        let mut last_ping = Instant::now();
        while Instant::now() < deadline {
            if last_ping.elapsed() >= Duration::from_secs(4) {
                if send_ping_once(&mut ws).await.is_err() {
                    push("wss ping write failed (socket closed)".into());
                    break;
                }
                last_ping = Instant::now();
            }
            match timeout(Duration::from_millis(500), ws.recv()).await {
                Ok(Ok(WsFrame::Text(t))) => push(summarize_wss_text(&t)),
                Ok(Ok(WsFrame::Ping(p))) => {
                    let _ = ws.send_pong(&p).await;
                    push(format!("wss RFC6455 ping received -> pong sent (len={})", p.len()));
                }
                Ok(Ok(WsFrame::Pong(_))) => push("wss RFC6455 pong received".into()),
                Ok(Ok(WsFrame::Binary(b))) => {
                    push(format!("wss unexpected binary frame on control (len={})", b.len()))
                }
                Ok(Ok(WsFrame::Close)) => {
                    push("wss close frame received".into());
                    break;
                }
                Ok(Err(_)) => {
                    push("wss recv I/O error / socket closed".into());
                    break;
                }
                Err(_) => {} // 500ms tick, loop until deadline
            }
        }
        push("wss probe listen window finished (closed by probe)".into());
        Vec::new()
    };

    // Hard upper bound so callers never park indefinitely on a dead USB socket.
    if let Ok(extra) = timeout(Duration::from_secs(listen_secs as u64 + 15), fut).await {
        lines.extend(extra);
    } else {
        push("wss probe hit hard overall timeout (aborted)".into());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telecom_info_summary_never_leaks_pii() {
        let raw = r#"TELECOM_INFO:{"number":"13800138000","callState":2,"sim":"1","op":"answerOp","remoteOp":"hangOp","isMuted":false,"SOSLocation":"SECRET_LOCATION","contactName":"张三","text":"{\"note\":\"TOP_SECRET\"}"}"#;
        let s = sanitize_control_text(raw).unwrap();
        assert!(s.contains("callState=2"), "{s}");
        assert!(s.contains("isMuted=false"), "{s}");
        assert!(s.contains("number_chars=11"), "{s}");
        assert!(s.contains("keys=["), "{s}");
        assert!(!s.contains("13800138000"), "leaked number: {s}");
        assert!(!s.contains("SECRET_LOCATION"), "leaked location: {s}");
        assert!(!s.contains("张三"), "leaked name: {s}");
        assert!(!s.contains("TOP_SECRET"), "leaked nested text: {s}");
        // `op` is a non-numeric string here so it is NOT printed.
        assert!(!s.contains("answerOp"), "string op leaked: {s}");
    }

    #[test]
    fn function_supported_reports_telecom_switch_booleans() {
        let raw = r#"FunctionSupported:{"notify_relay":{"pc_enable_switch":true},"telecom_hand_off":{"pc_enable_switch":true,"mobile_enable_switch":false,"secret_token":"LEAK_ME"}}"#;
        let s = sanitize_control_text(raw).unwrap();
        assert!(s.contains("pc_enable_switch=true"), "{s}");
        assert!(s.contains("mobile_enable_switch=false"), "{s}");
        assert!(!s.contains("LEAK_ME"), "{s}");
        assert!(!s.contains("secret_token") || !s.contains("LEAK_ME"));

        let absent = sanitize_control_text(r#"FunctionSupported:{"notify_relay":{}}"#).unwrap();
        assert!(absent.contains("telecom_hand_off=ABSENT"), "{absent}");
    }

    #[test]
    fn forward_message_with_nested_secrets_is_redacted() {
        let raw = r#"forward_telecom_message:{"id":14,"action":7,"payload":"13800138000 SECRET BODY"}"#;
        let s = sanitize_control_text(raw).unwrap();
        assert!(s.contains("id=14"), "{s}");
        assert!(s.contains("action=7"), "{s}");
        assert!(!s.contains("13800138000"), "{s}");
        assert!(!s.contains("SECRET BODY"), "{s}");
    }

    #[test]
    fn wss_text_summary_never_prints_text_payload() {
        let raw = r#"TELECOM_HANDOFF_EVENT:{"action":7,"id":14,"text":"caller=13800138000;place=BEIJING_SECRET"}"#;
        let s = summarize_wss_text(raw);
        assert!(s.contains("id=14"), "{s}");
        assert!(s.contains("action=7"), "{s}");
        assert!(!s.contains("13800138000"), "{s}");
        assert!(!s.contains("BEIJING_SECRET"), "{s}");

        let pong = summarize_wss_text(r#"TELECOM_HANDOFF_EVENT:{"action":7,"id":26,"text":"ping_1700000001"}"#);
        assert!(pong.contains("text_has_ping=true"), "{pong}");
        assert!(!pong.contains("1700000001"), "timestamp body leaked: {pong}");
    }

    #[test]
    fn build_cmd_is_official_shape() {
        let s = build_handoff_cmd(6, "ping_123");
        assert!(s.starts_with("TELECOM_HANDOFF_EVENT:"));
        let v: Value = serde_json::from_str(&s[HANDOFF_PREFIX.len()..]).unwrap();
        assert_eq!(v["action"], 7);
        assert_eq!(v["id"], 6);
        assert_eq!(v["text"], "ping_123");
    }

    #[tokio::test]
    async fn control_probe_waits_for_write_ack_and_sanitizes() {
        let (control, mut out_wire, in_tx, _sh) = ControlHandle::test_control();
        let (line_tx, mut line_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let task = tokio::spawn(run_control_probe(control, line_tx, cancel_rx));

        // Wire pump: answer the PC_CONFIG ack once written so probe can confirm.
        let wire_task = tokio::spawn(async move {
            let out = tokio::time::timeout(Duration::from_secs(2), out_wire.recv())
                .await
                .unwrap()
                .expect("PC_CONFIG queued");
            assert!(out.text.starts_with("PC_CONFIG:"), "{}", out.text);
            assert!(out.text.contains("\"phoneCall\":true"), "{}", out.text);
            if let Some(ack) = out.ack {
                let _ = ack.send(());
            }
        });
        wire_task.await.unwrap();

        let first = tokio::time::timeout(Duration::from_secs(2), line_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(first.contains("started"), "{first}");
        let second = tokio::time::timeout(Duration::from_secs(2), line_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(second.contains("confirmed written"), "{second}");

        in_tx
            .send(r#"TELECOM_INFO:{"number":"13912345678","callState":2}"#.into())
            .unwrap();
        let third = tokio::time::timeout(Duration::from_secs(2), line_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(third.contains("callState=2"), "{third}");
        assert!(!third.contains("13912345678"), "{third}");

        cancel_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn subprotocol_only_upgrade_omits_token_http_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while buf.len() < 8192 {
                sock.read_exact(&mut b).await.unwrap();
                buf.push(b[0]);
                if buf.ends_with(b"\r\n\r\n") { break; }
            }
            sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(buf).unwrap()
        });
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut ws = WsClient::new(sock);
        let st = ws
            .upgrade_subprotocol_only("127.0.0.1", "/telephone_handoff/control", "v1.hc.vivo.com.cn,TOK")
            .await
            .unwrap();
        assert!(st.contains("101"), "{st}");
        let req = server.await.unwrap();
        assert!(req.contains("Sec-WebSocket-Protocol: v1.hc.vivo.com.cn,TOK\r\n"), "{req}");
        assert!(!req.contains("newToken:"), "{req}");
        assert!(!req.contains("\r\ntoken:"), "{req}");
        assert!(!req.contains("self_device:"), "{req}");
    }

    #[test]
    fn forward_numeric_text_and_session_tag_are_safe() {
        let raw1 = r#"forward_telecom_message:{"id":14,"action":8,"sessionId":"SECRET-SESSION-UUID-12345","text":"7"}"#;
        let raw2 = r#"forward_telecom_message:{"id":14,"action":8,"sessionId":"SECRET-SESSION-UUID-12345","text":"4"}"#;
        let raw3 = r#"forward_telecom_message:{"id":14,"action":8,"sessionId":"OTHER-SESSION-99","text":"caller=13800138000"}"#;
        let s1 = sanitize_control_text(raw1).unwrap();
        let s2 = sanitize_control_text(raw2).unwrap();
        let s3 = sanitize_control_text(raw3).unwrap();
        assert!(s1.contains(" text=7"), "{s1}");
        assert!(s2.contains(" text=4"), "{s2}");
        // Same sessionId -> same tag; different -> different tag; raw never printed.
        let tag1: String = s1.split_whitespace().find(|w| w.starts_with("session_tag=")).unwrap().into();
        let tag2: String = s2.split_whitespace().find(|w| w.starts_with("session_tag=")).unwrap().into();
        let tag3: String = s3.split_whitespace().find(|w| w.starts_with("session_tag=")).unwrap().into();
        assert_eq!(tag1, tag2);
        assert_ne!(tag1, tag3);
        for s in [&s1, &s2, &s3] {
            assert!(!s.contains("SECRET-SESSION"), "{s}");
            assert!(!s.contains("OTHER-SESSION"), "{s}");
        }
        assert!(!s3.contains("13800138000"), "{s3}");

        let info = sanitize_control_text(r#"TELECOM_INFO:{"callState":2,"isVideoCall":true}"#).unwrap();
        assert!(info.contains("isVideoCall=true"), "{info}");
    }
}
