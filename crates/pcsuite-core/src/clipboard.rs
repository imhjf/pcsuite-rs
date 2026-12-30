//! Super-clipboard (text) over the 8904 relay.
//!
//! Flow: control WS `SHADOW_LIKE:startup` (declaring our key/iv + service ports)
//! → phone replies with its session key/iv → we send `SHADOW_LIKE:ready` → the
//! phone reverse-connects to our 8904 server → ruying frames carry GCM-encrypted
//! clipboard JSON (decrypt incoming with the phone key, encrypt outgoing with our
//! key). The PC-internal 9199 bus / worker-ack dance is intentionally omitted —
//! the phone only needs `startup` then `ready`.
//!
//! Text also rides the control WS as plain `CLIPBOARD_TEXT:` messages, the
//! official desktop's way round a phone that never connects to 8904 (and a path
//! the phone reliably consumes for PC → phone text). PC → phone short text uses
//! the control WS first and falls back to 8904 when WS enqueue fails or the text
//! is too long; phone → PC listens to both paths all the time. Images need 8904.
//!
//! The OS clipboard is reached through the [`ClipboardBackend`] trait so the core
//! stays OS-agnostic (the frontend/CLI provides the backend).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, Instant as TokioInstant};

use pcsuite_crypto::{gcm_decrypt, gcm_encrypt};
use pcsuite_net::ws::WsFrame;
use pcsuite_proto::clip::{self, PcInfo};
use pcsuite_proto::ruying::{self, Parsed, RuyingFrame};

use crate::config;
use crate::session::{ControlHandle, DeadReason};
use crate::vdfs;
use crate::wsconn::open_ws;

const ECHO_WINDOW: Duration = Duration::from_secs(6);

/// OS clipboard access, supplied by the frontend so the core stays portable.
///
/// Text is mandatory; the image methods are optional (default to "unsupported")
/// so a text-only backend keeps working and image sync just stays off.
pub trait ClipboardBackend: Send + Sync {
    /// Current clipboard text (`None` if empty / non-text).
    fn get_text(&self) -> Option<String>;
    /// Replace the clipboard text.
    fn set_text(&self, text: &str) -> Result<()>;
    /// A cheap fingerprint of the current clipboard image, or `None` if the
    /// clipboard holds no image. Used to detect *changes* without extracting the
    /// (possibly multi-megabyte) bytes every poll.
    fn image_signature(&self) -> Option<String> {
        None
    }
    /// Extract the current clipboard image as encoded bytes (e.g. JPEG).
    fn get_image(&self) -> Option<Vec<u8>> {
        None
    }
    /// Put an encoded image (with a mime hint like `"image/jpeg"`) on the clipboard.
    fn set_image(&self, _data: &[u8], _mime: &str) -> Result<()> {
        anyhow::bail!("image clipboard not supported by this backend")
    }
}

/// Where to run the clipboard relay.
pub struct ClipboardConfig {
    /// Control-WS host (`127.0.0.1` for USB; the phone IP for LAN).
    pub data_ip: String,
    /// Address the phone uses to reach our 8904 server (`127.0.0.1` over adb
    /// reverse for USB; our LAN IP otherwise).
    pub pc_ip: String,
    /// Local bind address for the 8904 server.
    pub bind_addr: String,
    pub token: String,
    pub open_id: String,
    pub device_name: String,
    /// `"USB"` or `"WLAN"`.
    pub connect_type: String,
    /// Host the phone's vdfs server is reachable at for image *fetch* (phone→PC).
    /// USB: `127.0.0.1` (adb-forwarded). LAN: the phone IP.
    pub vdfs_fetch_host: String,
    /// Port for the above. USB: `10382` (forward→phone 5678). LAN: `5678`.
    pub vdfs_fetch_port: u16,
    /// Direction: apply the phone's clipboard to this machine (phone→PC).
    pub recv_from_phone: bool,
    /// Direction: push this machine's clipboard to the phone (PC→phone).
    pub send_to_phone: bool,
}

/// Whether the phone is connected to our 8904 relay, which carries clipboard
/// images and the encrypted text frames. The control-WS handshake can succeed
/// while this never comes up (after a session that ended without `close`, the
/// phone's vdfs stops connecting back until it restarts). Text then still syncs
/// over the control WS, images don't — so it is tracked and surfaced on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipLink {
    /// Clipboard sync isn't enabled on this session.
    Off,
    /// The handshake is running; the phone hasn't connected to 8904 yet.
    Pending,
    /// The phone is connected to 8904.
    Up,
    /// The phone didn't connect in time, or its connection ended. Text still
    /// syncs over the control WS.
    Down,
}

impl ClipLink {
    pub fn as_str(self) -> &'static str {
        match self {
            ClipLink::Off => "off",
            ClipLink::Pending => "pending",
            ClipLink::Up => "up",
            ClipLink::Down => "down",
        }
    }
}

pub(crate) struct Shared {
    pub(crate) pc_key: String,
    pub(crate) pc_iv: String,
    phone_key: Option<String>,
    phone_iv: Option<String>,
    phone_id: String,
    pub(crate) outgoing: Option<mpsc::Sender<Vec<u8>>>,
    last_text: Option<String>,
    recent: HashMap<String, Instant>,
    // ── image plane (vdfs) ──
    /// Where to reach the phone's vdfs server (host, port) for image fetch.
    fetch_host: String,
    fetch_port: u16,
    /// Last phone image path we fetched (suppress refetch on repeated refs).
    last_image_ref: Option<String>,
    /// Signature of the clipboard image we last handled in *either* direction
    /// (suppress bouncing a just-received image back to the phone).
    last_image_sig: Option<String>,
    /// When false, incoming phone clipboard frames are read but NOT written to the
    /// OS clipboard (used to make the relay PC→phone only).
    pub(crate) apply_incoming: bool,
    /// 8904 link state, published to the session's watchers.
    link: watch::Sender<ClipLink>,
    /// The session's control WS, which carries clipboard text while 8904 is down
    /// (see [`clip::CLIPBOARD_TEXT_PREFIX`]). `None` for the standalone relay.
    control: Option<ControlHandle>,
    /// Runtime cancellation signal: once `true`, tasks stop sending handshakes
    /// and never write to the OS clipboard again.
    cancel: watch::Receiver<bool>,
}

impl Shared {
    fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
    fn mark(&mut self, text: &str) {
        let now = Instant::now();
        self.recent.insert(text.to_string(), now);
        self.recent.retain(|_, ts| now.duration_since(*ts) < ECHO_WINDOW);
    }
    fn recently_synced(&self, text: &str) -> bool {
        self.recent.get(text).is_some_and(|ts| ts.elapsed() < ECHO_WINDOW)
    }
}

pub(crate) type SharedRef = Arc<Mutex<Shared>>;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Random url-safe ASCII string used directly as raw key/iv bytes.
fn rand_chars(n: usize) -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rng = rand::thread_rng();
    (0..n).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect()
}

fn pad6(s: &str) -> [u8; 6] {
    let mut a = [0u8; 6];
    let b = s.as_bytes();
    let n = b.len().min(6);
    a[..n].copy_from_slice(&b[..n]);
    a
}

/// GCM-encrypt `plain` and wrap it in a ruying frame.
fn build_frame(plain: &[u8], key: &str, iv: &str, field_a: &str, field_b: &str, byte_c: u8) -> Result<Vec<u8>> {
    let cipher = gcm_encrypt(plain, key.as_bytes(), iv.as_bytes(), b"")
        .map_err(|e| anyhow::anyhow!("gcm encrypt: {e}"))?;
    let frame = RuyingFrame {
        version: ruying::VERSION,
        field_a: pad6(field_a),
        field_b: pad6(field_b),
        byte_c,
        byte_d: 0,
        field_e: *b"00000000000",
        cipher,
    };
    Ok(frame.build())
}

fn preview(s: &str) -> String {
    s.chars().take(40).collect()
}

/// Extract a string-valued JSON field (`"key":"value"`) by simple scan. Good enough
/// for the controlled byteC=8 task envelopes; not a general JSON parser.
#[allow(dead_code)] // used by the byteC=8 record-response parser (WIP)
fn extract_json_str(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let i = s.find(&pat)? + pat.len();
    let rest = &s[i..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Run the clipboard relay until the control WS closes.
pub async fn run_clipboard(cfg: ClipboardConfig, backend: Arc<dyn ClipboardBackend>) -> Result<()> {
    let pc_key = rand_chars(32);
    let pc_iv = rand_chars(16);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let shared = new_shared(
        pc_key.clone(),
        pc_iv.clone(),
        cfg.vdfs_fetch_host.clone(),
        cfg.vdfs_fetch_port,
        cfg.recv_from_phone,
        watch::channel(ClipLink::Pending).0,
        None,
        cancel_rx,
    );

    // 8904 relay server (phone reverse-connects here)
    let listener = TcpListener::bind(format!("{}:8904", cfg.bind_addr))
        .await
        .with_context(|| format!("bind {}:8904", cfg.bind_addr))?;
    tracing::info!(bind = %cfg.bind_addr, "8904 relay listening");

    // 5679 vdfs server (phone fetches PC images here; PC→phone paste)
    if cfg.send_to_phone {
        if let Err(e) = start_vdfs_server(&cfg.bind_addr, &pc_key, &pc_iv).await {
            tracing::warn!(err = %e, "vdfs 5679 server unavailable (PC→phone images off)");
        }
    }
    {
        let shared = shared.clone();
        let backend = backend.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        tracing::info!(%addr, "phone connected to 8904");
                        if let Err(e) = handle_8904(stream, shared.clone(), backend.clone()).await {
                            tracing::warn!(err = %e, "8904 connection ended");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(err = %e, "8904 accept failed; retrying");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });
    }

    // Mac/PC -> phone clipboard watcher
    if cfg.send_to_phone {
        let shared = shared.clone();
        let backend = backend.clone();
        let device_name = cfg.device_name.clone();
        tokio::spawn(async move { watcher(shared, backend, device_name).await });
    }

    // control WS + SHADOW_LIKE handshake (drives the session)
    let subproto = format!("{},{}", config::SUBPROTOCOL_BASE, cfg.token);
    let mut ws = open_ws(&cfg.data_ip, 10380, "/ws/heart-beat", &subproto, &cfg.token, 6)
        .await
        .context("control WS")?;
    tracing::info!("control WS 101; sending SHADOW_LIKE startup");
    let pc_id_s = config::clip_pc_id();
    let pcinfo = PcInfo {
        ip: &cfg.pc_ip,
        pc_device_id: &pc_id_s,
        pc_device_name: &cfg.device_name,
        key: &pc_key,
        iv: &pc_iv,
        account_open_id: &cfg.open_id,
        account_name: config::CLIP_NICK,
        connect_type: &cfg.connect_type,
    };
    ws.send_text(&clip::shadow_startup(&pcinfo, 8904, 5679)).await?;

    let mut last_ka = Instant::now();
    let mut ready_sent = false;
    loop {
        match timeout(Duration::from_secs(1), ws.recv()).await {
            Ok(Ok(WsFrame::Text(t))) => {
                if !ready_sent {
                    if let Some(sess) = clip::parse_shadow_reply(&t) {
                        {
                            let mut sh = shared.lock().await;
                            sh.phone_key = Some(sess.key);
                            sh.phone_iv = Some(sess.iv);
                            sh.phone_id = sess.mobile_device_id.clone();
                        }
                        ws.send_text(&clip::shadow_ready()).await?;
                        ready_sent = true;
                        tracing::info!(phone_id = %sess.mobile_device_id, "phone key received; sent SHADOW_LIKE ready");
                    }
                }
            }
            Ok(Ok(WsFrame::Ping(p))) => {
                ws.send_pong(&p).await.ok();
            }
            Ok(Ok(WsFrame::Close)) => break,
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::warn!(err = %e, "control WS recv");
                break;
            }
            Err(_) => {} // timeout -> keepalive below
        }
        if last_ka.elapsed() >= Duration::from_secs(3) {
            ws.send_text(pcsuite_proto::screen::KEEPALIVE).await.ok();
            last_ka = Instant::now();
        }
    }
    Ok(())
}

/// Aborts the wrapped task when dropped, so aborting/dropping `handle_8904`
/// (or its caller's future) never leaks the socket writer task.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Handle one phone 8904 connection: handshake, then decrypt incoming frames.
/// Cleanup (`outgoing` cleared with ownership check, writer aborted and awaited,
/// link published `Down` after `outgoing`) runs on *every* exit path: EOF, read
/// error, frame/encrypt error, or outer task abort.
async fn handle_8904(stream: TcpStream, shared: SharedRef, backend: Arc<dyn ClipboardBackend>) -> Result<()> {
    stream.set_nodelay(true).ok();
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    let mut cancel = {
        let mut sh = shared.lock().await;
        if sh.is_cancelled() {
            return Ok(());
        }
        sh.outgoing = Some(tx.clone());
        sh.cancel.clone()
    };

    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if wr.write_all(&frame).await.is_err() {
                break;
            }
        }
    });
    let mut writer_guard = AbortOnDrop(writer);

    let mut writer_reaped = false;
    let result = run_8904_conn(&mut rd, &mut writer_guard.0, &tx, &shared, &backend, &mut cancel, &mut writer_reaped).await;

    writer_guard.0.abort();
    // Awaiting a completed JoinHandle twice panics on Tokio >= 1.5x; only await
    // here if run_8904_conn did not already poll it to completion in select!.
    if !writer_reaped {
        let _ = (&mut writer_guard.0).await;
    }
    drop(writer_guard);

    let (cleared_current, link, cancelled) = {
        let mut sh = shared.lock().await;
        let current = sh.outgoing.as_ref().is_some_and(|cur| cur.same_channel(&tx));
        if current {
            sh.outgoing = None;
        }
        (current, sh.link.clone(), sh.is_cancelled())
    };
    drop(tx);
    if cleared_current && !cancelled {
        link.send_replace(ClipLink::Down);
    }
    result
}

async fn run_8904_conn(
    rd: &mut tokio::net::tcp::OwnedReadHalf,
    writer: &mut JoinHandle<()>,
    tx: &mpsc::Sender<Vec<u8>>,
    shared: &SharedRef,
    backend: &Arc<dyn ClipboardBackend>,
    cancel: &mut watch::Receiver<bool>,
    writer_reaped: &mut bool,
) -> Result<()> {
    // handshake: command:1 (announce) + command:5 (request clipboard), byteC=100
    {
        let (pc_key, pc_iv, phone_id) = {
            let sh = shared.lock().await;
            (sh.pc_key.clone(), sh.pc_iv.clone(), sh.phone_id.clone())
        };
        let pc_id_owned = config::clip_pc_id();
        let pc_id = pc_id_owned.as_str();
        let f1 = build_frame(clip::command_announce(pc_id).as_bytes(), &pc_key, &pc_iv, &phone_id, pc_id, 100)?;
        let f2 = build_frame(clip::command_request_clipboard().as_bytes(), &pc_key, &pc_iv, &phone_id, pc_id, 100)?;
        tx.send(f1).await.ok();
        tx.send(f2).await.ok();
        tracing::info!("8904 handshake sent (command 1 + 5)");

        // opt-in: send a byteC=8 MediaStore sync request to try to pull the index.
        // Type/byteD overridable via env so we can probe without rebuilding.
        if std::env::var_os("PCSUITE_SYNC_REQ").is_some() {
            let ty: i64 = std::env::var("PCSUITE_SYNC_TYPE").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
            let byte_d: u8 = std::env::var("PCSUITE_SYNC_BYTED").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            let task_id = uuid::Uuid::new_v4().to_string().to_uppercase();
            let inner = format!(
                r#"{{"sourceDeviceId":"{pc_id}","targetDeviceId":"{phone_id}","lastReceiveVersion":0,"modifiedTime":0,"syncTag":"{task_id}","syncedPublicDataCount":0,"syncedMaxPublicDataFilesId":0,"pubVersion":0}}"#
            );
            let inner_esc = inner.replace('\\', "\\\\").replace('"', "\\\"");
            let task = format!(r#"[{{"data":"{inner_esc}","taskId":"{task_id}","type":{ty}}}]"#);
            match gcm_encrypt(task.as_bytes(), pc_key.as_bytes(), pc_iv.as_bytes(), b"") {
                Ok(cipher) => {
                    let frame = RuyingFrame {
                        version: ruying::VERSION,
                        field_a: pad6(&phone_id),
                        field_b: pad6(pc_id),
                        byte_c: 8,
                        byte_d,
                        field_e: *b"00000000000",
                        cipher,
                    };
                    tx.send(frame.build()).await.ok();
                    tracing::info!(ty, byte_d, req = %task, "[sync] sent byteC=8 sync request");
                }
                Err(e) => tracing::warn!(err = %e, "[sync] encrypt failed"),
            }
        }
    }

    // opt-in on-demand vdfs browse/download test: proves list/stat/read work any
    // time the session is up (no image-copy trigger). PCSUITE_BROWSE=<path>[;<path>],
    // PCSUITE_PULL=<remote file> downloads to /tmp/pull_<name>.
    if let Ok(spec) = std::env::var("PCSUITE_BROWSE") {
        let (pk, piv, pid, fhost, fport) = {
            let sh = shared.lock().await;
            (sh.phone_key.clone(), sh.phone_iv.clone(), sh.phone_id.clone(), sh.fetch_host.clone(), sh.fetch_port)
        };
        if let (Some(pk), Some(piv)) = (pk, piv) {
            for path in spec.split(';').filter(|s| !s.is_empty()) {
                match vdfs::list_dir(&fhost, fport, &pk, &piv, &pid, path).await {
                    Ok(entries) => {
                        let dirs = entries.iter().filter(|e| e.is_dir()).count();
                        let files = entries.iter().filter(|e| e.is_file()).count();
                        tracing::info!(%path, n = entries.len(), dirs, files, "[browse] list_dir OK");
                        for e in entries.iter().take(40) {
                            let kind = if e.is_dir() { "DIR " } else { "FILE" };
                            let full = format!("{}/{}", path.trim_end_matches('/'), e.name);
                            let sz = if e.is_file() {
                                vdfs::stat(&fhost, fport, &pk, &piv, &pid, &full).await.map(|s| s.size as i64).unwrap_or(-1)
                            } else { -1 };
                            tracing::info!("[browse]   {kind} {sz:>11}  {}", e.name);
                        }
                    }
                    Err(e) => tracing::warn!(err = %e, %path, "[browse] list_dir FAILED"),
                }
            }
            if let Ok(rp) = std::env::var("PCSUITE_PULL") {
                match vdfs::fetch(&fhost, fport, &pk, &piv, &pid, &rp).await {
                    Ok(bytes) => {
                        let out = format!("/tmp/pull_{}", rp.rsplit('/').next().unwrap_or("file"));
                        let _ = std::fs::write(&out, &bytes);
                        tracing::info!(n = bytes.len(), %out, "[browse] download OK");
                    }
                    Err(e) => tracing::warn!(err = %e, %rp, "[browse] download FAILED"),
                }
            }
        } else {
            tracing::warn!("[browse] no phone key yet");
        }
    }

    // read loop; if the writer dies on a socket error, end the connection too.
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 65536];
    'read: loop {
        let n = tokio::select! {
            biased;
            r = cancel.changed() => {
                if r.is_err() || *cancel.borrow() {
                    break 'read;
                }
                continue 'read;
            }
            r = &mut *writer => {
                *writer_reaped = true;
                if let Err(e) = r {
                    tracing::debug!(err = %e, "8904 writer task ended");
                }
                break 'read;
            }
            r = rd.read(&mut tmp) => r?,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        loop {
            match ruying::parse(&buf) {
                Parsed::Frame(frame, used) => {
                    buf.drain(..used);
                    on_frame(&frame, shared, backend).await;
                }
                Parsed::NeedMore(_) => break,
                Parsed::Invalid => {
                    // Dump the head so we can reverse what the phone sent (seen in a
                    // burst right before PC→phone clipboard came back to life).
                    let head = &buf[..buf.len().min(64)];
                    tracing::warn!(len = buf.len(), head = %hex::encode(head), "invalid 8904 frame; clearing buffer");
                    buf.clear();
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Put clipboard text from the phone on the OS clipboard, unless it is what we
/// just sent or received: the phone reports every write to its clipboard as a
/// change, ours included, and with the control-WS path on top of 8904 the same
/// text can arrive twice. `via` names the path, for the log.
async fn apply_phone_text(shared: &SharedRef, backend: &Arc<dyn ClipboardBackend>, text: &str, via: &str) {
    let cancel = {
        let mut sh = shared.lock().await;
        if sh.is_cancelled() || !sh.apply_incoming || sh.last_text.as_deref() == Some(text) || sh.recently_synced(text) {
            return;
        }
        sh.last_text = Some(text.to_string());
        sh.mark(text);
        sh.cancel.clone()
    };
    let backend = backend.clone();
    let t = text.to_string();
    let applied = tokio::task::spawn_blocking(move || {
        if *cancel.borrow() {
            return false;
        }
        backend.set_text(&t).is_ok()
    })
    .await;
    if matches!(applied, Ok(true)) {
        tracing::info!(text = %preview(text), via, "[phone→PC] clipboard text → OS clipboard");
    }
}

/// Process one inbound ruying frame (phone -> PC).
async fn on_frame(frame: &RuyingFrame, shared: &SharedRef, backend: &Arc<dyn ClipboardBackend>) {
    let (phone_key, phone_iv) = {
        let sh = shared.lock().await;
        (sh.phone_key.clone(), sh.phone_iv.clone())
    };
    let (Some(pk), Some(piv)) = (phone_key, phone_iv) else {
        tracing::debug!(byte_c = frame.byte_c, "8904 frame (no phone key yet)");
        return;
    };
    let plain = match gcm_decrypt(&frame.cipher, pk.as_bytes(), piv.as_bytes(), b"") {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(err = %e, byte_c = frame.byte_c, "frame decrypt failed");
            return;
        }
    };
    let text = String::from_utf8_lossy(&plain);
    tracing::debug!(
        byte_c = frame.byte_c,
        len = plain.len(),
        content = %text.chars().take(90).collect::<String>(),
        "8904 frame in"
    );

    match frame.byte_c {
        2 => {
            if let Some(clip_text) = clip::clip_text_from_json(&text) {
                apply_phone_text(shared, backend, &clip_text, "8904").await;
            } else if let Some(img) = clip::clip_image_from_json(&text) {
                // Image clipboard: the frame carries only a path; pull the bytes over
                // vdfs and drop them on the OS clipboard. Done off the 8904 read loop.
                let proceed = {
                    let mut sh = shared.lock().await;
                    if !sh.apply_incoming || sh.last_image_ref.as_deref() == Some(img.path.as_str()) {
                        false
                    } else {
                        sh.last_image_ref = Some(img.path.clone());
                        true
                    }
                };
                if proceed {
                    tokio::spawn(fetch_image_task(img, shared.clone(), backend.clone()));
                }
            }
        }
        100 => {
            // 8904 command bus (phone↔PC). Logged at info so the next live
            // connection shows exactly which commands the phone sends.
            tracing::info!(cmd = %preview(&text), "[phone] command frame");
            // The phone announces itself with command:1 (carrying its localDevice +
            // key/iv) right after reverse-connecting. The original relay answers with
            // command:6, which registers the PC as a routable device on the phone
            // (v.n()+r.K()+setCipherKey → "pc notify connect"). Without this, the
            // phone never pushes *change* clipboards back to us (only the one-shot
            // command:5 response). Echo localDevice → remoteDevice, mark online.
            if let Some(local_device) = clip::command_local_device(&text) {
                let (pc_key, pc_iv, phone_id, out) = {
                    let sh = shared.lock().await;
                    (sh.pc_key.clone(), sh.pc_iv.clone(), sh.phone_id.clone(), sh.outgoing.clone())
                };
                let pc_id_owned = config::clip_pc_id();
                let payload = clip::command_register_remote(&local_device);
                match build_frame(payload.as_bytes(), &pc_key, &pc_iv, &phone_id, &pc_id_owned, 100) {
                    Ok(frame) => {
                        if let Some(out) = out {
                            let _ = out.send(frame).await;
                            tracing::info!("[8904] command:1 → replied command:6 (register PC as clipboard partner)");
                        } else {
                            tracing::warn!("[8904] got command:1 but no outgoing channel to reply command:6");
                        }
                    }
                    Err(e) => tracing::warn!(err = %e, "[8904] build command:6 reply failed"),
                }
            }
        }
        8 => {
            // byteC=8 = MediaStore index (the data behind the original's file page).
            // Opt-in dump (PCSUITE_INDEX_DUMP=1) so we can reverse its format.
            if std::env::var_os("PCSUITE_INDEX_DUMP").is_some() {
                use std::io::Write;
                let path = "/tmp/vdfs_index_dump.bin";
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = f.write_all(&plain);
                }
                let head: String = text.chars().take(160).collect();
                tracing::info!(
                    len = plain.len(), byte_d = frame.byte_d,
                    field_a = %hex::encode(frame.field_a), field_b = %hex::encode(frame.field_b),
                    field_e = ?String::from_utf8_lossy(&frame.field_e),
                    head = %head, "[index] byteC=8 frame → {path}"
                );
            }
            // Respond to the phone's type-10005 sync beacon with a SyncRequestBean,
            // reusing the beacon's taskId (correlation). Knobs via env.
            if std::env::var_os("PCSUITE_SYNC_REPLY").is_some() && text.contains("\"type\":10005") {
                {
                    let (pc_key, pc_iv, phone_id, out) = {
                        let sh = shared.lock().await;
                        (sh.pc_key.clone(), sh.pc_iv.clone(), sh.phone_id.clone(), sh.outgoing.clone())
                    };
                    let pc_id_owned = config::clip_pc_id();
                    let pc_id = pc_id_owned.as_str();
                    // Reversed from vivorelay Database_operations::SyncRequestBean + GetFormatData:
                    // on the phone's type-10005 beacon, the PC replies with a fresh-UUID envelope
                    // of type 1000 carrying the 8-field sync state (full sync = all zero/empty).
                    let ty: i64 = std::env::var("PCSUITE_SYNC_TYPE").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
                    let byte_d: u8 = std::env::var("PCSUITE_SYNC_BYTED").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                    // syncTag MUST be a fresh UUID (empty "" is treated as no-op by the phone);
                    // the session's envelope taskId == syncTag (confirmed from the original's relay.log).
                    let task_id = uuid::Uuid::new_v4().to_string().to_uppercase();
                    let inner = format!(
                        r#"{{"sourceDeviceId":"{pc_id}","targetDeviceId":"{phone_id}","lastReceiveVersion":0,"modifiedTime":0,"syncTag":"{task_id}","syncedPublicDataCount":0,"syncedMaxPublicDataFilesId":0,"pubVersion":0}}"#
                    );
                    let inner = if std::env::var_os("PCSUITE_SYNC_ARR").is_some() { format!("[{inner}]") } else { inner };
                    let inner_esc = inner.replace('\\', "\\\\").replace('"', "\\\"");
                    let task = format!(r#"[{{"data":"{inner_esc}","taskId":"{task_id}","type":{ty}}}]"#);
                    if let (Some(out), Ok(cipher)) =
                        (out, gcm_encrypt(task.as_bytes(), pc_key.as_bytes(), pc_iv.as_bytes(), b""))
                    {
                        let frame = RuyingFrame {
                            version: ruying::VERSION,
                            field_a: pad6(&phone_id),
                            field_b: pad6(pc_id),
                            byte_c: 8,
                            byte_d,
                            field_e: *b"00000000000",
                            cipher,
                        };
                        let _ = out.send(frame.build()).await;
                        tracing::info!(ty, byte_d, %task_id, "[sync] replied to 10005 beacon");
                    }
                }
            }
        }
        _ => {} // 101 (heartbeat) etc. ignored for text relay
    }
}

/// Fetch a phone image referenced by an 8904 frame and put it on the OS clipboard.
async fn fetch_image_task(img: clip::ImageRef, shared: SharedRef, backend: Arc<dyn ClipboardBackend>) {
    let (pk, piv, pid, host, port, mut cancel) = {
        let sh = shared.lock().await;
        if sh.is_cancelled() || !sh.apply_incoming {
            return;
        }
        (sh.phone_key.clone(), sh.phone_iv.clone(), sh.phone_id.clone(), sh.fetch_host.clone(), sh.fetch_port, sh.cancel.clone())
    };
    let (Some(pk), Some(piv)) = (pk, piv) else {
        tracing::warn!("image ref but no phone key yet; skipping fetch");
        return;
    };
    let fetched = tokio::select! {
        biased;
        _ = cancel.changed() => return,
        r = vdfs::fetch(&host, port, &pk, &piv, &pid, &img.path) => r,
    };
    let bytes = match fetched {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(err = %e, path = %img.path, "[phone→PC] image fetch failed");
            return;
        }
    };
    if *cancel.borrow() {
        return;
    }

    // ── opt-in real-device probe (PCSUITE_VDFS_PROBE=1): the phone's vdfs port is
    // open right now (we just fetched), so exercise the new list_dir/stat against it.
    if std::env::var_os("PCSUITE_VDFS_PROBE").is_some() {
        let img_dir = img.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/").to_string();
        // list the image's own dir, plus a path that contains subdirectories so we
        // can confirm DT_DIR (d_type==4) decoding on real hardware.
        for dir in [img_dir.as_str(), "/storage/emulated/0"] {
            match vdfs::list_dir(&host, port, &pk, &piv, &pid, dir).await {
                Ok(entries) => {
                    let dirs = entries.iter().filter(|e| e.is_dir()).count();
                    let files = entries.iter().filter(|e| e.is_file()).count();
                    tracing::info!(%dir, n = entries.len(), dirs, files, "[vdfs-probe] list_dir OK");
                    for e in entries.iter().take(30) {
                        let kind = if e.is_dir() { "DIR " } else if e.is_file() { "FILE" } else { "?   " };
                        tracing::info!("[vdfs-probe]   {kind} {}", e.name);
                    }
                }
                Err(e) => tracing::warn!(err = %e, %dir, "[vdfs-probe] list_dir failed"),
            }
        }
        match vdfs::stat(&host, port, &pk, &piv, &pid, &img.path).await {
            Ok(st) => tracing::info!(
                mode = format!("0o{:o}", st.mode), size = st.size, mtime = st.mtime,
                is_dir = st.is_dir(), is_file = st.is_file(), "[vdfs-probe] stat OK"
            ),
            Err(e) => tracing::warn!(err = %e, "[vdfs-probe] stat failed"),
        }
    }

    let n = bytes.len();
    let mime = mime_from_path(&img.path).to_string();
    let b = backend.clone();
    let cancel_check = cancel.clone();
    let shared_for_check = shared.clone();
    let set = tokio::task::spawn_blocking(move || {
        // Hold the guard across set_image so a concurrent direction-disable
        // (which locks shared to set apply_incoming=false) cannot complete and
        // return while a stale write is still pending after the check.
        let sh = shared_for_check.blocking_lock();
        if *cancel_check.borrow() || !sh.apply_incoming {
            return Err(anyhow::anyhow!("clipboard receive disabled or cancelled"));
        }
        let res = b.set_image(&bytes, &mime);
        drop(sh);
        res
    })
    .await;
    match set {
        Ok(Ok(())) => {
            // record the resulting clipboard signature so the watcher won't bounce it back
            let b2 = backend.clone();
            if let Ok(Some(sig)) = tokio::task::spawn_blocking(move || b2.image_signature()).await {
                let mut sh = shared.lock().await;
                if !sh.is_cancelled() {
                    sh.last_image_sig = Some(sig);
                }
            }
            tracing::info!(path = %img.path, bytes = n, "[phone→PC] image → OS clipboard");
        }
        Ok(Err(e)) => tracing::warn!(err = %e, "[phone→PC] set_image failed"),
        Err(e) => tracing::warn!(err = %e, "[phone→PC] set_image task join failed"),
    }
}

/// Poll the OS clipboard and forward changes to the phone (PC -> phone). Text is
/// sent inline; an image is staged to a temp file and sent as a vdfs reference (the
/// phone then fetches it from our 5679 server), which needs 8904.
async fn watcher(shared: SharedRef, backend: Arc<dyn ClipboardBackend>, device_name: String) {
    let mut cancel = shared.lock().await.cancel.clone();
    // seed last_text/image so we don't immediately resend whatever is already there
    {
        let b = backend.clone();
        if let Ok(Some(cur)) = tokio::task::spawn_blocking(move || b.get_text()).await {
            shared.lock().await.last_text = Some(cur);
        }
        let b = backend.clone();
        if let Ok(sig) = tokio::task::spawn_blocking(move || b.image_signature()).await {
            shared.lock().await.last_image_sig = sig;
        }
    }

    loop {
        tokio::select! {
            biased;
            r = cancel.changed() => {
                if r.is_err() || *cancel.borrow() {
                    break;
                }
                continue;
            }
            _ = tokio::time::sleep(Duration::from_millis(700)) => {}
        }
        if *cancel.borrow() {
            break;
        }
        let cur = {
            let b = backend.clone();
            tokio::task::spawn_blocking(move || b.get_text()).await.ok().flatten()
        };
        let cur = cur.unwrap_or_default();

        if !cur.is_empty() {
            // Decide a route *without* touching last_text/mark yet. Dedup state is
            // updated only once the frame is enqueued on 8904 or the control WS
            // socket write completed, so a failed send is retried on the next tick.
            let (relay, control_msg, relay_available, ws_fits) = {
                let sh = shared.lock().await;
                if sh.is_cancelled() || sh.last_text.as_deref() == Some(cur.as_str()) || sh.recently_synced(&cur) {
                    continue;
                }
                let relay = sh.outgoing.clone().and_then(|tx| {
                    let pc_id = config::clip_pc_id();
                    let json =
                        clip::clip_text_json(&pc_id, &device_name, config::CLIP_NICK, &cur, now_ms());
                    match build_frame(json.as_bytes(), &sh.pc_key, &sh.pc_iv, &sh.phone_id, &pc_id, 2) {
                        Ok(frame) => Some((tx, frame)),
                        Err(e) => {
                            tracing::warn!(err = %e, "build clipboard frame");
                            None
                        }
                    }
                });
                let relay_available = sh.outgoing.is_some();
                let ws_msg = clip::control_clip_text(&cur);
                let ws_fits = ws_msg.is_some();
                let control_msg = sh.control.clone().zip(ws_msg);
                (relay, control_msg, relay_available, ws_fits)
            };

            let mut sent = false;
            // `CLIPBOARD_TEXT:` over the control WS is bidirectional on the phone
            // and the path we can confirm it consumes; 8904 byteC=2 text frames can
            // be dropped by the phone even while its 8904 socket stays ESTABLISHED.
            if let Some((control, msg)) = control_msg {
                // `control.send` is enqueue-only: if `control_task`'s socket write then
                // fails it drops the ack, which surfaces here as Err so we can still
                // fall back to 8904 on this tick instead of losing the text.
                // Outcomes:
                // - ack received       -> written to WS socket: mark sent, no 8904 copy.
                // - ack sender dropped -> definite socket write failure/close: fall back to 8904 now.
                // - ack timeout        -> UNKNOWN (still queued/in-flight): do NOT also send on 8904
                //                         (could arrive later and duplicate or overwrite newer text);
                //                         put a short dedup cooldown so we don't hammer WS every 700ms.
                let ws_outcome = match timeout(Duration::from_secs(2), control.send_acked(msg)).await {
                    Ok(Ok(ack_rx)) => match timeout(Duration::from_secs(2), ack_rx).await {
                        Ok(Ok(())) => 0u8,       // written
                        Ok(Err(_)) => 1u8,       // dropped ack -> definite failure
                        Err(_) => 2u8,           // timeout -> unknown / still in flight
                    },
                    _ => 1u8, // channel closed -> definite failure
                };
                if ws_outcome == 0 {
                    let mut sh = shared.lock().await;
                    sh.last_text = Some(cur.clone());
                    sh.mark(&cur);
                    sent = true;
                    tracing::info!(text = %preview(&cur), "[PC→phone] clipboard text (control link)");
                } else if ws_outcome == 2 {
                    let mut sh = shared.lock().await;
                    sh.mark(&cur); // ECHO_WINDOW cooldown; retry on a later tick if still unsent
                    sent = true;   // suppress immediate 8904 duplicate for this tick
                    tracing::warn!(text = %preview(&cur), "clipboard: WS ack timed out (in flight?); deferring retry to avoid duplicate");
                }
            }
            if !sent {
                if let Some((tx, frame)) = relay {
                    match tx.send(frame).await {
                        Ok(()) => {
                            let mut sh = shared.lock().await;
                            sh.last_text = Some(cur.clone());
                            sh.mark(&cur);
                            sent = true;
                            tracing::info!(text = %preview(&cur), "[PC→phone] clipboard text (8904)");
                        }
                        Err(_) => {
                            // Drop the dead sender only if it is still the current one.
                            let mut sh = shared.lock().await;
                            if sh.outgoing.as_ref().is_some_and(|cur_tx| cur_tx.same_channel(&tx)) {
                                sh.outgoing = None;
                            }
                        }
                    }
                }
            }
            if !sent && !ws_fits {
                if relay_available {
                    tracing::warn!(
                        bytes = cur.len(),
                        "[PC→phone] clipboard text could not use 8904 and is too long for the control link — not sent"
                    );
                } else {
                    tracing::warn!(
                        bytes = cur.len(),
                        "[PC→phone] clipboard text too long for the control link and 8904 is down — not sent"
                    );
                }
            }
            continue;
        }

        // ── image (text empty) ── only bother extracting bytes when the cheap
        // signature shows a *new* image and a phone is connected.
        let sig = {
            let b = backend.clone();
            tokio::task::spawn_blocking(move || b.image_signature()).await.ok().flatten()
        };
        let Some(sig) = sig else { continue };
        let fresh = {
            let sh = shared.lock().await;
            sh.outgoing.is_some() && sh.last_image_sig.as_deref() != Some(sig.as_str())
        };
        if !fresh {
            continue;
        }
        let bytes = {
            let b = backend.clone();
            tokio::task::spawn_blocking(move || b.get_image()).await.ok().flatten()
        };
        let Some(bytes) = bytes else {
            // mark seen anyway so we don't retry a non-extractable image every 700ms
            shared.lock().await.last_image_sig = Some(sig);
            continue;
        };
        let macpath = match write_clip_image(&bytes, now_ms()) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(err = %e, "stage clipboard image failed");
                continue;
            }
        };
        let backslash = macpath.replace('/', "\\");
        let to_send = {
            let sh = shared.lock().await;
            let pc_id = config::clip_pc_id();
            let json = clip::clip_image_ref_json(
                &pc_id,
                &device_name,
                config::CLIP_NICK,
                &backslash,
                "image/jpeg",
                now_ms(),
            );
            match build_frame(json.as_bytes(), &sh.pc_key, &sh.pc_iv, &sh.phone_id, &pc_id, 2) {
                Ok(frame) => sh.outgoing.clone().map(|tx| (tx, frame)),
                Err(e) => {
                    tracing::warn!(err = %e, "build image-ref frame");
                    None
                }
            }
        };
        if let Some((tx, frame)) = to_send {
            if tx.send(frame).await.is_ok() {
                shared.lock().await.last_image_sig = Some(sig);
                tracing::info!(bytes = bytes.len(), path = %macpath, "[PC→phone] clipboard image (ref → 5679 serve)");
            }
        } else {
            shared.lock().await.last_image_sig = Some(sig);
        }
    }
}

// ───────────────────────── shared building blocks (used by the unified session) ─────────────────────────

/// Generate a fresh PC key (32 chars) + iv (16 chars) for the relay.
pub(crate) fn rand_clip_keys() -> (String, String) {
    (rand_chars(32), rand_chars(16))
}

/// Build the shared relay state. `fetch_host`/`fetch_port` locate the phone's vdfs
/// server for image fetch (phone→PC).
pub(crate) fn new_shared(
    pc_key: String,
    pc_iv: String,
    fetch_host: String,
    fetch_port: u16,
    apply_incoming: bool,
    link: watch::Sender<ClipLink>,
    control: Option<ControlHandle>,
    cancel: watch::Receiver<bool>,
) -> SharedRef {
    Arc::new(Mutex::new(Shared {
        pc_key,
        pc_iv,
        phone_key: None,
        phone_iv: None,
        phone_id: "52467a".into(),
        outgoing: None,
        last_text: None,
        recent: HashMap::new(),
        fetch_host,
        fetch_port,
        last_image_ref: None,
        last_image_sig: None,
        apply_incoming,
        link,
        control,
        cancel,
    }))
}

/// Bind and spawn the vdfs 5679 server (serves PC images to the phone). The phone
/// reaches it over `adb reverse` (USB) or our LAN IP.
pub(crate) async fn start_vdfs_server(bind_addr: &str, pc_key: &str, pc_iv: &str) -> Result<JoinHandle<()>> {
    let listener = TcpListener::bind(format!("{bind_addr}:5679"))
        .await
        .with_context(|| format!("bind {bind_addr}:5679"))?;
    tracing::info!(bind = %bind_addr, "vdfs 5679 serving (PC→phone images)");
    Ok(vdfs::spawn_server(listener, pc_key.into(), pc_iv.into(), config::clip_pc_id()))
}

/// Mime hint from a path's extension (defaults to JPEG).
fn mime_from_path(path: &str) -> &'static str {
    match path.rsplit('.').next().map(str::to_ascii_lowercase).as_deref() {
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("bmp") => "image/bmp",
        Some("tif") | Some("tiff") => "image/tiff",
        _ => "image/jpeg",
    }
}

/// Persist clipboard image bytes to a temp file the phone can later fetch over the
/// 5679 server. Returns the local path.
fn write_clip_image(bytes: &[u8], ts: u64) -> Result<String> {
    let dir = std::env::temp_dir().join("pcsuite-clip");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("img_{ts}.jpeg"));
    std::fs::write(&path, bytes)?;
    Ok(path.to_string_lossy().into_owned())
}

/// Spawn the 8904 accept loop (phone reverse-connections). Connection handlers
/// live in a `JoinSet` so dropping/aborting the accept task also drops every
/// handler (and its writer). `accept()` errors are retried, never fatal.
pub(crate) fn spawn_8904_server(
    listener: TcpListener,
    shared: SharedRef,
    backend: Arc<dyn ClipboardBackend>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (link, mut cancel) = {
            let sh = shared.lock().await;
            (sh.link.clone(), sh.cancel.clone())
        };
        let mut conns: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                r = cancel.changed() => {
                    if r.is_err() || *cancel.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            tracing::info!(%addr, "phone connected to 8904");
                            link.send_replace(ClipLink::Up);
                            let shared = shared.clone();
                            let backend = backend.clone();
                            conns.spawn(async move {
                                if let Err(e) = handle_8904(stream, shared, backend).await {
                                    tracing::warn!(err = %e, "8904 connection ended");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(err = %e, "8904 accept failed; retrying");
                            tokio::select! {
                                _ = cancel.changed() => break,
                                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                            }
                        }
                    }
                }
                Some(res) = conns.join_next(), if !conns.is_empty() => {
                    if let Err(e) = res {
                        if !e.is_cancelled() {
                            tracing::warn!(err = %e, "8904 connection task failed");
                        }
                    }
                    if link.borrow().eq(&ClipLink::Up) && conns.is_empty() {
                        let still_connected = { shared.lock().await.outgoing.is_some() };
                        if !still_connected {
                            link.send_replace(ClipLink::Down);
                        }
                    }
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    })
}

/// Spawn the OS-clipboard watcher (PC → phone).
pub(crate) fn spawn_watcher(
    shared: SharedRef,
    backend: Arc<dyn ClipboardBackend>,
    device_name: String,
) -> JoinHandle<()> {
    tokio::spawn(async move { watcher(shared, backend, device_name).await })
}

/// Spawn the phone → PC half of the control-WS clipboard: put each
/// `CLIPBOARD_TEXT:` the phone sends on the OS clipboard. Runs whether or not
/// 8904 is up (see [`clip::CLIPBOARD_TEXT_PREFIX`] for why).
pub(crate) fn spawn_control_listener(
    control: ControlHandle,
    shared: SharedRef,
    backend: Arc<dyn ClipboardBackend>,
) -> JoinHandle<()> {
    use tokio::sync::broadcast::error::RecvError;
    tokio::spawn(async move {
        let mut rx = control.subscribe();
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if let Some(text) = clip::control_clip_text_from(&msg) {
                        apply_phone_text(&shared, &backend, text, "control").await;
                    }
                }
                Err(RecvError::Lagged(n)) => tracing::warn!(n, "clipboard: missed control messages"),
                Err(RecvError::Closed) => break,
            }
        }
    })
}

/// How long to wait for the phone's key before re-sending `startup`, and how
/// many times to re-send. A phone that answers does so within ~0.5s even over
/// Tailscale; one that stays silent past this has lost the message on its side.
/// `resolve_device_id` in the FFI waits out this whole window before it gives
/// up on the device id, so keep the two in step.
pub const SHADOW_REPLY_WAIT: Duration = Duration::from_secs(3);
pub const SHADOW_STARTUP_RESENDS: u32 = 2;

/// How long after `ready` the phone gets to connect to our 8904 relay. It
/// normally does within ~0.2s, over Wi-Fi and USB alike.
pub const RELAY_CONNECT_WAIT: Duration = Duration::from_secs(5);

/// Phone-side vdfs `CONNECT_DeviceServer` port (`q3/a.b()`).
const VDFS_SERVER_PORT: u16 = 8903;

/// 1-byte `-127` (`0x81`) payload with its 8-byte BE64 length prefix.
/// Receiving this on 8903 triggers `handleDisconnect` (`p3/b.java` → `l3/r.b()`),
/// which clears the stale `DeviceInfoInternal` and `DeviceClient` for the sender's
/// IP without being blocked by `connectStatus == 0`.
const VDFS_DISCONNECT_FRAME: [u8; 9] = [0, 0, 0, 0, 0, 0, 0, 1, 0x81];

/// Recovery cadence after a failed handshake round or an unexpected drop:
/// 5 s settle debounce (no-op if the phone reconnects on its own), then 15 s /
/// 60 s backoff between failed rounds, then 5-minute cooldowns. Budget resets
/// only after `STABLE_UP_RESET` of continuous `Up`.
pub(crate) const RECOVER_DEBOUNCE: Duration = Duration::from_secs(5);
pub(crate) const RECOVER_BACKOFF_1: Duration = Duration::from_secs(15);
pub(crate) const RECOVER_BACKOFF_2: Duration = Duration::from_secs(60);
pub(crate) const RECOVER_COOLDOWN: Duration = Duration::from_secs(5 * 60);
pub(crate) const STABLE_UP_RESET: Duration = Duration::from_secs(60);

/// Spawn the single per-runtime recovery coordinator. Re-sends the original
/// `startup_msg` (same PC key/iv — idempotent on the phone) and applies only
/// SHADOW replies arriving *after* the round's baseline sequence number.
pub(crate) fn spawn_clipboard_supervisor(
    control: ControlHandle,
    shared: SharedRef,
    startup_msg: String,
    dead_rx: watch::Receiver<Option<DeadReason>>,
    vdfs_reset_host: Option<String>,
) -> JoinHandle<()> {
    tokio::spawn(run_clipboard_supervisor(control, shared, startup_msg, dead_rx, vdfs_reset_host, VDFS_SERVER_PORT))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitEnd {
    Stop,
    Timer,
    LinkEvent,
}

async fn wait_until(
    deadline: TokioInstant,
    cancel: &mut watch::Receiver<bool>,
    dead: &mut watch::Receiver<Option<DeadReason>>,
    link: &mut watch::Receiver<ClipLink>,
) -> WaitEnd {
    if *cancel.borrow() || dead.borrow().is_some() || *link.borrow() == ClipLink::Off {
        return WaitEnd::Stop;
    }
    tokio::select! {
        biased;
        r = cancel.changed() => {
            let _ = r;
            WaitEnd::Stop
        }
        r = dead.changed() => {
            let _ = r;
            WaitEnd::Stop
        }
        r = link.changed() => {
            if r.is_err() { WaitEnd::Stop } else { WaitEnd::LinkEvent }
        }
        _ = tokio::time::sleep_until(deadline) => WaitEnd::Timer,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundOutcome {
    Up,
    Failed,
    RelayTimeout,
    Stop,
}

async fn run_clipboard_supervisor(
    control: ControlHandle,
    shared: SharedRef,
    startup_msg: String,
    mut dead_rx: watch::Receiver<Option<DeadReason>>,
    vdfs_reset_host: Option<String>,
    vdfs_port: u16,
) {
    let (mut cancel_rx, mut link_rx) = {
        let sh = shared.lock().await;
        (sh.cancel.clone(), sh.link.subscribe())
    };
    let mut failures: u32 = 0;
    let mut initial = true;

    'outer: loop {
        if *cancel_rx.borrow() || dead_rx.borrow().is_some() {
            return;
        }
        // Up monitoring: only 60 s of *continuous* Up resets the failure budget.
        if *link_rx.borrow() == ClipLink::Up {
            initial = false;
            let up_since = TokioInstant::now();
            loop {
                match wait_until(up_since + STABLE_UP_RESET, &mut cancel_rx, &mut dead_rx, &mut link_rx).await {
                    WaitEnd::Stop => return,
                    WaitEnd::Timer => {
                        failures = 0;
                        continue 'outer;
                    }
                    WaitEnd::LinkEvent => {
                        if *link_rx.borrow() == ClipLink::Up {
                            continue;
                        }
                        break;
                    }
                }
            }
        }

        // Settle debounce after a runtime drop (skipped for the very first enable
        // handshake so initial arming keeps its immediate startup). Any self-
        // reconnect during the window cancels recovery with zero `startup` sent.
        if !initial {
            let until = TokioInstant::now() + RECOVER_DEBOUNCE;
            loop {
                match wait_until(until, &mut cancel_rx, &mut dead_rx, &mut link_rx).await {
                    WaitEnd::Stop => return,
                    WaitEnd::Timer => break,
                    WaitEnd::LinkEvent => {
                        if *link_rx.borrow() == ClipLink::Up {
                            continue 'outer;
                        }
                    }
                }
            }
        }

        loop {
            if *cancel_rx.borrow() || dead_rx.borrow().is_some() {
                return;
            }
            if *link_rx.borrow() == ClipLink::Up {
                continue 'outer;
            }
            let allow_cached = initial;
            initial = false;
            match run_handshake_round(
                &control,
                &shared,
                &startup_msg,
                allow_cached,
                &mut cancel_rx,
                &mut dead_rx,
                &mut link_rx,
            )
            .await
            {
                RoundOutcome::Up => continue 'outer,
                RoundOutcome::Stop => return,
                outcome @ (RoundOutcome::Failed | RoundOutcome::RelayTimeout) => {
                    // 8903 disconnect frame clears a stale vdfs record for this IP; only
                    // poke it when handshake succeeded (ready sent) but 8904 never came
                    // back, NOT when the phone simply never replied. Never poke while a
                    // connection is already coming back Up, and stay cancellable.
                    
                    let do_vdfs_reset = outcome == RoundOutcome::RelayTimeout;
                    if do_vdfs_reset {
                        if let Some(phone_ip) = vdfs_reset_host.as_deref() {
                            tracing::warn!(%phone_ip, "clipboard: relay timed out — sending vdfs 8903 reset before retry");
                            tokio::select! {
                                biased;
                                r = cancel_rx.changed() => { let _ = r; return; }
                                r = dead_rx.changed() => { let _ = r; return; }
                                r = link_rx.changed() => {
                                    if r.is_err() { return; }
                                    if *link_rx.borrow() == ClipLink::Up { continue 'outer; }
                                }
                                r = tokio::time::timeout(Duration::from_secs(5), reset_phone_vdfs(phone_ip, vdfs_port)) => match r {
                                    Ok(Ok(())) => {}
                                    Ok(Err(e)) => tracing::warn!(err = %e, %phone_ip, "clipboard: vdfs 8903 reset failed"),
                                    Err(_) => tracing::warn!(%phone_ip, "clipboard: vdfs 8903 reset timed out"),
                                }
                            }
                        }
                    }
                    shared.lock().await.link.send_if_modified(|l| {
                        if *l == ClipLink::Up || *l == ClipLink::Off {
                            return false;
                        }
                        *l = ClipLink::Down;
                        true
                    });
                    let delay = match failures {
                        0 => RECOVER_BACKOFF_1,
                        1 => RECOVER_BACKOFF_2,
                        _ => RECOVER_COOLDOWN,
                    };
                    failures = failures.saturating_add(1);
                    tracing::warn!(
                        delay_s = delay.as_secs(),
                        failures,
                        "clipboard: handshake round did not bring up 8904; retrying after backoff"
                    );
                    let until = TokioInstant::now() + delay;
                    loop {
                        match wait_until(until, &mut cancel_rx, &mut dead_rx, &mut link_rx).await {
                            WaitEnd::Stop => return,
                            WaitEnd::Timer => break,
                            WaitEnd::LinkEvent => {
                                if *link_rx.borrow() == ClipLink::Up {
                                    continue 'outer;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn send_control_interruptible(
    control: &ControlHandle,
    msg: String,
    cancel: &mut watch::Receiver<bool>,
    dead: &mut watch::Receiver<Option<DeadReason>>,
) -> Option<bool> {
    tokio::select! {
        biased;
        r = cancel.changed() => { let _ = r; None }
        r = dead.changed() => { let _ = r; None }
        r = tokio::time::timeout(Duration::from_secs(2), control.send(msg)) => Some(matches!(r, Ok(Ok(())))),
    }
}

/// One handshake round: send `startup` up to `1 + SHADOW_STARTUP_RESENDS` times
/// (same message/key/iv), accept only replies with sequence > `round_base_seq`,
/// send `ready`, then give 8904 `RELAY_CONNECT_WAIT` to connect. Throughout the
/// whole round (including the 5 s relay wait), an existing `Up` or a fresh phone
/// connection immediately aborts the round without another `startup`.
async fn run_handshake_round(
    control: &ControlHandle,
    shared: &SharedRef,
    startup_msg: &str,
    allow_cached_shadow: bool,
    cancel: &mut watch::Receiver<bool>,
    dead: &mut watch::Receiver<Option<DeadReason>>,
    link: &mut watch::Receiver<ClipLink>,
) -> RoundOutcome {
    if *cancel.borrow() || dead.borrow().is_some() {
        return RoundOutcome::Stop;
    }
    if *link.borrow() == ClipLink::Up {
        return RoundOutcome::Up;
    }
    let mut seq_rx = control.shadow_seq_watch();
    let round_base_seq = seq_rx.borrow_and_update().0;

    let round_started = TokioInstant::now();
    for attempt in 0..=SHADOW_STARTUP_RESENDS {
        if *cancel.borrow() || dead.borrow().is_some() {
            return RoundOutcome::Stop;
        }
        if *link.borrow() == ClipLink::Up {
            return RoundOutcome::Up;
        }
        if attempt > 0 {
            tracing::warn!(
                attempt = attempt + 1,
                "clipboard: no new phone reply within {}s — re-sending SHADOW_LIKE startup (same key/iv)",
                SHADOW_REPLY_WAIT.as_secs()
            );
        }
        match send_control_interruptible(control, startup_msg.to_string(), cancel, dead).await {
            None => return RoundOutcome::Stop,
            Some(false) => {
                tracing::warn!("clipboard: control WS enqueue timed out/failed; will retry after backoff");
                return RoundOutcome::Failed;
            }
            Some(true) => {}
        }
        if attempt == 0 && allow_cached_shadow {
            // Compatibility with the initial arming: the phone may have announced
            // before we recorded the baseline. Only round 0 accepts this retained
            // value; recovery rounds require seq > round_base_seq.
            if let Some(t) = control.last_shadow() {
                if clip::parse_shadow_reply(&t).is_some() && apply_shadow(control, shared, &t).await {
                    return await_relay_round(shared, &mut seq_rx, round_base_seq, cancel, dead, link).await;
                }
            }
        }

        let deadline = round_started + SHADOW_REPLY_WAIT * (attempt + 1);
        loop {
            tokio::select! {
                biased;
                r = cancel.changed() => { let _ = r; return RoundOutcome::Stop; }
                r = dead.changed() => { let _ = r; return RoundOutcome::Stop; }
                r = link.changed() => {
                    if r.is_err() { return RoundOutcome::Stop; }
                    if *link.borrow() == ClipLink::Up { return RoundOutcome::Up; }
                }
                r = seq_rx.changed() => {
                    if r.is_err() { return RoundOutcome::Stop; }
                    let (seq, text) = seq_rx.borrow_and_update().clone();
                    if seq > round_base_seq {
                        if let Some(t) = text {
                            if clip::parse_shadow_reply(&t).is_some() {
                                if apply_shadow(control, shared, &t).await {
                                    return await_relay_round(shared, &mut seq_rx, seq, cancel, dead, link).await;
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
    }

    tracing::warn!(
        "clipboard: phone never answered this handshake round — text goes over the control link while images stay on 8904"
    );
    RoundOutcome::Failed
}

async fn await_relay_round(
    shared: &SharedRef,
    seq_rx: &mut watch::Receiver<(u64, Option<String>)>,
    mut last_seq: u64,
    cancel: &mut watch::Receiver<bool>,
    dead: &mut watch::Receiver<Option<DeadReason>>,
    link: &mut watch::Receiver<ClipLink>,
) -> RoundOutcome {
    let deadline = TokioInstant::now() + RELAY_CONNECT_WAIT;
    loop {
        if *cancel.borrow() || dead.borrow().is_some() {
            return RoundOutcome::Stop;
        }
        if *link.borrow() == ClipLink::Up {
            return RoundOutcome::Up;
        }
        tokio::select! {
            biased;
            r = cancel.changed() => { let _ = r; return RoundOutcome::Stop; }
            r = dead.changed() => { let _ = r; return RoundOutcome::Stop; }
            r = link.changed() => {
                if r.is_err() { return RoundOutcome::Stop; }
                if *link.borrow() == ClipLink::Up { return RoundOutcome::Up; }
            }
            r = seq_rx.changed() => {
                if r.is_err() { return RoundOutcome::Stop; }
                let (seq, text) = seq_rx.borrow_and_update().clone();
                if seq > last_seq {
                    last_seq = seq;
                    if let Some(t) = text {
                        if let Some(sess) = clip::parse_shadow_reply(&t) {
                            let mut sh = shared.lock().await;
                            sh.phone_key = Some(sess.key);
                            sh.phone_iv = Some(sess.iv);
                            sh.phone_id = sess.mobile_device_id;
                            tracing::info!("clipboard: updated phone key/iv from newer reply while awaiting 8904");
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                tracing::warn!(
                    secs = RELAY_CONNECT_WAIT.as_secs(),
                    "clipboard: phone answered but didn't connect to 8904 in time"
                );
                return RoundOutcome::RelayTimeout;
            }
        }
    }
}

/// Ask the phone's vdfs TCP server (8903) to drop any stale PC connection entry
/// matching our IP (`p3/b.java` `-127` → `handleDisconnect`), then pause briefly
/// so the phone's handler finishes removing the entry before we re-handshake.
async fn reset_phone_vdfs(phone_ip: &str, port: u16) -> Result<()> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect((phone_ip, port)))
        .await
        .with_context(|| format!("connect {phone_ip}:{port} timed out"))??;
    stream.set_nodelay(true).ok();
    stream.write_all(&VDFS_DISCONNECT_FRAME).await?;
    stream.flush().await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}

/// If `t` is a phone SHADOW_LIKE reply carrying a key, store it and send `ready`.
async fn apply_shadow(control: &ControlHandle, shared: &SharedRef, t: &str) -> bool {
    let Some(sess) = clip::parse_shadow_reply(t) else {
        return false;
    };
    {
        let mut sh = shared.lock().await;
        if sh.is_cancelled() {
            return false;
        }
        sh.phone_key = Some(sess.key);
        sh.phone_iv = Some(sess.iv);
        sh.phone_id = sess.mobile_device_id;
    }
    // Only count handshake as ready when `ready` actually enqueued; otherwise the
    // phone was never told to open 8904 and its absence is NOT a stale-vdfs signal.
    if matches!(timeout(Duration::from_secs(2), control.send(clip::shadow_ready())).await, Ok(Ok(()))) {
        tracing::info!("clipboard: phone key received; sent SHADOW_LIKE ready");
        true
    } else {
        tracing::warn!("clipboard: phone key received but SHADOW_LIKE ready enqueue failed; will retry");
        false
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    pub(crate) struct TestBackend {
        text: std::sync::Mutex<Option<String>>,
        pub(crate) set_count: AtomicUsize,
    }

    impl TestBackend {
        pub(crate) fn with_text(t: &str) -> Arc<Self> {
            Arc::new(Self {
                text: std::sync::Mutex::new(Some(t.to_string())),
                set_count: AtomicUsize::new(0),
            })
        }

        pub(crate) fn set_local(&self, t: &str) {
            *self.text.lock().unwrap() = Some(t.to_string());
        }
    }

    impl ClipboardBackend for TestBackend {
        fn get_text(&self) -> Option<String> {
            self.text.lock().unwrap().clone()
        }
        fn set_text(&self, text: &str) -> Result<()> {
            *self.text.lock().unwrap() = Some(text.to_string());
            self.set_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    pub(crate) fn shadow_reply_json(key: &str, iv: &str, device_id: &str) -> String {
        format!(
            "SHADOW_LIKE:{}",
            serde_json::json!({
                "type": "shadow",
                "data": { "mobileDeviceInfo": { "key": key, "iv": iv, "mobileDeviceId": device_id } }
            })
        )
    }

    pub(crate) fn push_phone_reply(shadow_tx: &watch::Sender<(u64, Option<String>)>, key: &str, id: &str) {
        let msg = shadow_reply_json(key, "iv1234567890123", id);
        shadow_tx.send_modify(|(seq, cur)| {
            *seq += 1;
            *cur = Some(msg);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{push_phone_reply, shadow_reply_json, TestBackend};
    use super::*;
    use crate::session::Outbound;
    use tokio::net::TcpListener;
    use tokio::time::advance;

    fn make_shared(control: Option<ControlHandle>) -> SharedRef {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        std::mem::forget(cancel_tx); // keep sender alive for tests that never cancel via tx
        new_shared(
            "0123456789abcdef0123456789abcdef".into(),
            "fedcba9876543210".into(),
            "127.0.0.1".into(),
            10382,
            true,
            watch::channel(ClipLink::Up).0,
            control,
            cancel_rx,
        )
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    async fn wait_outgoing_set(shared: &SharedRef) -> mpsc::Sender<Vec<u8>> {
        for _ in 0..200 {
            if let Some(tx) = shared.lock().await.outgoing.clone() {
                return tx;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("outgoing was never installed");
    }

    #[tokio::test]
    async fn handle_8904_eof_cleans_route_and_closes_writer() {
        let shared = make_shared(None);
        let backend = TestBackend::with_text("init");
        let (mut client, server) = pair().await;
        shared.lock().await.link.send_replace(ClipLink::Up);

        let h = tokio::spawn(handle_8904(server, shared.clone(), backend));
        let tx_before = wait_outgoing_set(&shared).await;
        assert!(shared.lock().await.outgoing.is_some());

        // Half-close client write -> server read sees clean EOF (n == 0).
        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(3), h).await.unwrap().unwrap().unwrap();

        let sh = shared.lock().await;
        assert!(sh.outgoing.is_none(), "outgoing must be cleared on EOF");
        assert_eq!(*sh.link.borrow(), ClipLink::Down, "link must be Down after cleanup");
        drop(sh);
        drop(tx_before);

        // Writer task aborted and socket dropped: client sees EOF (read returns 0),
        // not an open socket kept alive by a leaked writer task.
        let saw_eof = timeout(Duration::from_secs(2), async {
            let mut chunk = [0u8; 1024];
            loop {
                match client.read(&mut chunk).await {
                    Ok(0) => return true,
                    Ok(_) => continue, // drain queued handshake frames until closed
                    Err(_) => return true, // connection closed/reset by server teardown
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(saw_eof, "server write half must be closed once writer is terminated");
    }

    #[tokio::test]
    async fn handle_8904_tcp_reset_still_cleans_route() {
        let shared = make_shared(None);
        let backend = TestBackend::with_text("init");
        let (client, server) = pair().await;
        shared.lock().await.link.send_replace(ClipLink::Up);

        let h = tokio::spawn(handle_8904(server, shared.clone(), backend));
        wait_outgoing_set(&shared).await;

        // Force RST via SO_LINGER=0 so the server's read returns ECONNRESET (`?`).
        let sock = socket2::SockRef::from(&client);
        sock.set_linger(Some(Duration::ZERO)).unwrap();
        drop(sock);
        drop(client);

        let res = timeout(Duration::from_secs(3), h).await.unwrap().unwrap();
        assert!(res.is_err(), "TCP RST read error should surface Err from inner loop");
        let sh = shared.lock().await;
        assert!(sh.outgoing.is_none(), "outgoing must be cleared even on RST error (`?` path)");
        assert_eq!(*sh.link.borrow(), ClipLink::Down);
    }

    #[tokio::test]
    async fn run_8904_conn_marks_completed_writer_reaped() {
        let shared = make_shared(None);
        let backend: Arc<dyn ClipboardBackend> = TestBackend::with_text("init");
        let (client, server) = pair().await;
        let (_cr, _cw) = client.into_split(); // keep peer socket open & silent
        let (mut rd, _wr) = server.into_split();
        let (tx, _rx) = mpsc::channel(8);
        let mut writer = tokio::spawn(async {}); // finishes immediately -> writer branch wins
        let (_cancel_tx, mut cancel) = watch::channel(false); // keep sender alive so cancel.changed() pends
        let mut writer_reaped = false;
        let _ = timeout(
            Duration::from_secs(3),
            run_8904_conn(&mut rd, &mut writer, &tx, &shared, &backend, &mut cancel, &mut writer_reaped),
        )
        .await
        .expect("run_8904_conn should exit when writer ends");
        assert!(writer_reaped, "writer branch reaped JoinHandle; outer must not await it again");
    }

    #[tokio::test]
    async fn handle_8904_old_exit_preserves_new_connection_sender() {
        let shared = make_shared(None);
        let backend = TestBackend::with_text("init");
        let (client_a, server_a) = pair().await;
        shared.lock().await.link.send_replace(ClipLink::Up);
        let ha = tokio::spawn(handle_8904(server_a, shared.clone(), backend.clone()));
        let tx_a = wait_outgoing_set(&shared).await;

        let (client_b, server_b) = pair().await;
        let hb = tokio::spawn(handle_8904(server_b, shared.clone(), backend.clone()));
        let mut tx_b = None;
        for _ in 0..200 {
            let cur = shared.lock().await.outgoing.clone();
            if let Some(cur) = cur {
                if !cur.same_channel(&tx_a) {
                    tx_b = Some(cur);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let tx_b = tx_b.expect("B replaced outgoing with its own sender");
        assert!(!tx_b.same_channel(&tx_a));

        // Close A while B is the active sender: A's cleanup must NOT clear B nor set Down.
        drop(client_a);
        let _ = timeout(Duration::from_secs(3), ha).await.unwrap().unwrap();

        {
            let sh = shared.lock().await;
            let out = sh.outgoing.as_ref().expect("B's outgoing still installed");
            assert!(!out.same_channel(&tx_a), "stale sender A must not remain");
            assert_eq!(*sh.link.borrow(), ClipLink::Up, "stale exit must not publish Down over B");
        }

        drop(client_b);
        let _ = timeout(Duration::from_secs(3), hb).await.unwrap().unwrap();
        let sh = shared.lock().await;
        assert!(sh.outgoing.is_none(), "current connection B cleanup clears outgoing");
        assert_eq!(*sh.link.borrow(), ClipLink::Down);
    }

    async fn collect_out(out_rx: &mut mpsc::Receiver<Outbound>) -> Vec<String> {
        let mut v = Vec::new();
        while let Ok(item) = out_rx.try_recv() {
            v.push(item.text);
        }
        v
    }

    #[tokio::test]
    async fn watcher_prefers_control_ws_over_healthy_relay() {
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let shared = make_shared(Some(control));
        let (tx_ok, mut rx_ok) = mpsc::channel::<Vec<u8>>(16);
        shared.lock().await.outgoing = Some(tx_ok);

        let backend = TestBackend::with_text("initial");
        let wh = spawn_watcher(shared.clone(), backend.clone(), "Mac".into());
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend.set_local("short-text-over-ws");

        let item = timeout(Duration::from_secs(3), out_rx.recv()).await.unwrap().expect("WS message");
        assert_eq!(clip::control_clip_text_from(&item.text), Some("short-text-over-ws"));
        if let Some(ack) = item.ack { let _ = ack.send(()); } // simulate socket write completion
        pump().await;
        assert_eq!(shared.lock().await.last_text.as_deref(), Some("short-text-over-ws"));
        assert!(rx_ok.try_recv().is_err(), "short text on WS must not also go to 8904");

        let extra = timeout(Duration::from_millis(1500), out_rx.recv()).await;
        assert!(extra.is_err(), "already-sent text must not be re-pushed (got {extra:?})");
        wh.abort();
        let _ = wh.await;
    }

    #[tokio::test]
    async fn watcher_falls_back_to_8904_when_ws_socket_write_drops_ack() {
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        // Simulate `control_task` socket write failing: it drops Outbound (and its ack
        // sender) without sending on the ack channel, exactly as session.rs `break 'run`.
        let drain_task = tokio::spawn(async move { while let Some(_item) = out_rx.recv().await { /* drop drops ack */ } });
        let shared = make_shared(Some(control));
        let (tx_ok, mut rx_ok) = mpsc::channel::<Vec<u8>>(16);
        shared.lock().await.outgoing = Some(tx_ok);

        let backend = TestBackend::with_text("initial");
        let wh = spawn_watcher(shared.clone(), backend.clone(), "Mac".into());
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend.set_local("ws-socket-write-fails");

        let frame = timeout(Duration::from_secs(4), rx_ok.recv()).await.unwrap().expect("fallback 8904 frame");
        assert!(!frame.is_empty());
        assert_eq!(shared.lock().await.last_text.as_deref(), Some("ws-socket-write-fails"));
        let again = timeout(Duration::from_secs(2), rx_ok.recv()).await;
        assert!(again.is_err(), "fallback send must dedup subsequent ticks");
        wh.abort();
        drain_task.abort();
        let _ = wh.await;
    }

    #[tokio::test]
    async fn watcher_falls_back_to_8904_when_control_ws_closed() {
        let (control, out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        drop(out_rx);
        let shared = make_shared(Some(control));
        let (tx_ok, mut rx_ok) = mpsc::channel::<Vec<u8>>(16);
        shared.lock().await.outgoing = Some(tx_ok);

        let backend = TestBackend::with_text("initial");
        let wh = spawn_watcher(shared.clone(), backend.clone(), "Mac".into());
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend.set_local("ws-closed-use-8904");

        let frame = timeout(Duration::from_secs(3), rx_ok.recv()).await.unwrap().expect("frame on 8904");
        assert!(!frame.is_empty());
        assert_eq!(shared.lock().await.last_text.as_deref(), Some("ws-closed-use-8904"));
        wh.abort();
        let _ = wh.await;
    }

    #[tokio::test]
    async fn watcher_drops_dead_outgoing_when_control_ws_closed_and_relay_fails() {
        let (control, out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        drop(out_rx);
        let shared = make_shared(Some(control));
        let (dead_tx, dead_rx) = mpsc::channel::<Vec<u8>>(4);
        drop(dead_rx);
        shared.lock().await.outgoing = Some(dead_tx);

        let backend = TestBackend::with_text("initial");
        let wh = spawn_watcher(shared.clone(), backend.clone(), "Mac".into());
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend.set_local("both-paths-fail");

        let deadline = Instant::now() + Duration::from_secs(3);
        while shared.lock().await.outgoing.is_some() {
            assert!(Instant::now() < deadline, "dead outgoing sender was not cleared");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(shared.lock().await.last_text.as_deref(), Some("initial"));
        wh.abort();
        let _ = wh.await;
    }

    #[tokio::test]
    async fn watcher_uses_8904_for_oversized_text_without_ws_duplicate() {
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let shared = make_shared(Some(control));
        let (tx_ok, mut rx_ok) = mpsc::channel::<Vec<u8>>(16);
        shared.lock().await.outgoing = Some(tx_ok);

        let long_text = "x".repeat(clip::CONTROL_CLIP_MAX);
        let backend = TestBackend::with_text("initial");
        let wh = spawn_watcher(shared.clone(), backend.clone(), "Mac".into());
        tokio::time::sleep(Duration::from_millis(100)).await;
        backend.set_local(&long_text);

        let frame = timeout(Duration::from_secs(3), rx_ok.recv()).await.unwrap().expect("frame on 8904");
        assert!(!frame.is_empty());
        assert_eq!(shared.lock().await.last_text.as_deref(), Some(long_text.as_str()));
        let ws = timeout(Duration::from_millis(1200), out_rx.recv()).await;
        assert!(ws.is_err(), "oversized text on 8904 must not also be sent on WS (got {ws:?})");
        wh.abort();
        let _ = wh.await;
    }

    #[tokio::test]
    async fn cancelled_shared_blocks_late_clipboard_writes() {
        let (_link_tx, _lrx) = watch::channel(ClipLink::Off);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let shared = new_shared(
            "0123456789abcdef0123456789abcdef".into(),
            "fedcba9876543210".into(),
            "127.0.0.1".into(),
            10382,
            true,
            _link_tx,
            None,
            cancel_rx,
        );
        cancel_tx.send_replace(true);
        let concrete = TestBackend::with_text("before");
        let backend: Arc<dyn ClipboardBackend> = concrete.clone();
        apply_phone_text(&shared, &backend, "late-text", "test").await;
        assert_eq!(concrete.set_count.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(concrete.get_text().as_deref(), Some("before"));
    }

    // ── Recovery supervisor (virtual clock, pure channels — no sockets) ──

    fn startup_count(msgs: &[String], startup: &str) -> usize {
        msgs.iter().filter(|m| m.as_str() == startup).count()
    }

    async fn pump() {
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
    }

    fn drain_texts(rx: &mut mpsc::Receiver<Outbound>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(item.text);
        }
        out
    }

    async fn step_secs(rx: &mut mpsc::Receiver<Outbound>, secs: u64) -> Vec<String> {
        advance(Duration::from_secs(secs)).await;
        pump().await;
        drain_texts(rx)
    }

    async fn bind_fake_vdfs() -> (u16, mpsc::Receiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 9];
                if tokio::io::AsyncReadExt::read_exact(&mut stream, &mut buf).await.is_ok() {
                    let _ = tx.send(buf.to_vec()).await;
                }
            }
        });
        (port, rx)
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_8903_reset_only_after_relay_timeout_not_no_reply() {
        // A) Handshake reply + ready, then 8904 never connects -> RelayTimeout -> 8903 reset sent.
        let (port_a, mut frames_a) = bind_fake_vdfs().await;
        let (control_a, mut out_rx_a, _in_tx_a, shadow_tx_a) = ControlHandle::test_control();
        let shared_a = make_shared(Some(control_a.clone()));
        let (_dead_tx_a, dead_rx_a) = watch::channel(None);
        shared_a.lock().await.link.send_replace(ClipLink::Pending);
        let sup_a = tokio::spawn(run_clipboard_supervisor(
            control_a, shared_a, "TEST_STARTUP".into(), dead_rx_a, Some("127.0.0.1".into()), port_a,
        ));
        pump().await;
        assert_eq!(startup_count(&drain_texts(&mut out_rx_a), "TEST_STARTUP"), 1);
        push_phone_reply(&shadow_tx_a, "fresh_key_0123456789abcdef0123456", "phone_x");
        pump().await;
        assert!(drain_texts(&mut out_rx_a).contains(&clip::shadow_ready()), "ready sent after phone key");
        let _ = step_secs(&mut out_rx_a, 5).await;
        for _ in 0..5 { advance(Duration::from_millis(400)).await; pump().await; }
        let got = timeout(Duration::from_millis(50), frames_a.recv()).await.unwrap().expect("8903 reset frame");
        assert_eq!(got.as_slice(), &VDFS_DISCONNECT_FRAME);
        sup_a.abort();

        // B) Phone never replies -> Failed (not RelayTimeout) -> NO 8903 frame.
        let (port_b, mut frames_b) = bind_fake_vdfs().await;
        let (control_b, mut out_rx_b, _in_tx_b, _shadow_tx_b) = ControlHandle::test_control();
        let shared_b = make_shared(Some(control_b.clone()));
        let (_dead_tx_b, dead_rx_b) = watch::channel(None);
        shared_b.lock().await.link.send_replace(ClipLink::Pending);
        let sup_b = tokio::spawn(run_clipboard_supervisor(
            control_b, shared_b.clone(), "TEST_STARTUP".into(), dead_rx_b, Some("127.0.0.1".into()), port_b,
        ));
        // Pump FIRST so spawned supervisor polls its timers before advancing the virtual clock.
        pump().await;
        assert_eq!(startup_count(&drain_texts(&mut out_rx_b), "TEST_STARTUP"), 1, "initial startup must have fired");
        let m1 = step_secs(&mut out_rx_b, 9).await; // round 1: 9s window -> 2 resends -> Failed
        assert_eq!(startup_count(&m1, "TEST_STARTUP"), 2, "round 1 must resend twice over 9s");
        assert_eq!(*shared_b.lock().await.link.borrow(), ClipLink::Down, "failed round must publish Down");
        assert!(frames_b.try_recv().is_err(), "no SHADOW reply must NOT trigger an 8903 reset frame");
        // Cross 15s backoff so round 2 starts (proves supervisor reached backoff and is healthy).
        let m2 = step_secs(&mut out_rx_b, 15).await;
        assert_eq!(startup_count(&m2, "TEST_STARTUP"), 1, "round 2 must start after 15s backoff");
        assert!(frames_b.try_recv().is_err(), "still no 8903 frame after repeated no-reply rounds");
        sup_b.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_self_reconnect_in_debounce_sends_no_startup() {
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let shared = make_shared(Some(control.clone()));
        let (dead_tx, dead_rx) = watch::channel(None);
        let _keep_dead = dead_tx;
        shared.lock().await.link.send_replace(ClipLink::Up);

        let sup = spawn_clipboard_supervisor(control, shared.clone(), "TEST_STARTUP".into(), dead_rx, None);
        pump().await;
        assert_eq!(drain_texts(&mut out_rx).len(), 0);

        // Drop from Up -> 5s debounce; phone reconnects at t=3s on its own.
        shared.lock().await.link.send_replace(ClipLink::Down);
        pump().await;
        let m = step_secs(&mut out_rx, 3).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0);
        shared.lock().await.link.send_replace(ClipLink::Up);
        pump().await;
        let m = step_secs(&mut out_rx, 120).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0, "no startup after phone self-reconnected in debounce");

        // Now drop again and let the 5s debounce fully elapse -> one startup round starts.
        shared.lock().await.link.send_replace(ClipLink::Down);
        pump().await;
        let m = step_secs(&mut out_rx, 4).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0);
        let m = step_secs(&mut out_rx, 1).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 1);
        sup.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_ignores_stale_shadow_updates_params_and_resets_budget() {
        let (control, mut out_rx, _in_tx, shadow_tx) = ControlHandle::test_control();
        // Pre-existing stale reply in last_shadow (seq = 1) before recovery starts.
        push_phone_reply(&shadow_tx, "stale_key_0123456789abcdef01234", "old_phone_id");
        assert!(control.last_shadow().is_some());

        let shared = make_shared(Some(control.clone()));
        let (_dead_tx, dead_rx) = watch::channel(None);
        shared.lock().await.link.send_replace(ClipLink::Up);
        let sup = spawn_clipboard_supervisor(control, shared.clone(), "TEST_STARTUP".into(), dead_rx, None);
        pump().await;
        assert!(drain_texts(&mut out_rx).is_empty());

        // Drop link -> after 5s debounce round 1 starts; stale reply must NOT satisfy it.
        shared.lock().await.link.send_replace(ClipLink::Down);
        pump().await;
        assert_eq!(startup_count(&step_secs(&mut out_rx, 5).await, "TEST_STARTUP"), 1);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 3).await, "TEST_STARTUP"), 1);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 3).await, "TEST_STARTUP"), 1);
        assert!(shared.lock().await.phone_key.is_none(), "stale reply key must never be applied");
        // t = 14s: 3rd attempt's 3s window expires -> round 1 fails, 15s backoff begins.
        assert_eq!(startup_count(&step_secs(&mut out_rx, 3).await, "TEST_STARTUP"), 0);

        // 15s backoff (not 60s on first failure), then round 2 attempt 1.
        assert_eq!(startup_count(&step_secs(&mut out_rx, 14).await, "TEST_STARTUP"), 0);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 1).await, "TEST_STARTUP"), 1);

        // Fresh reply (seq = 2 > baseline 1) arrives -> params updated and ready sent.
        push_phone_reply(&shadow_tx, "fresh_key_0123456789abcdef0123456", "new_phone_id");
        pump().await;
        let msgs = drain_texts(&mut out_rx);
        let ready = clip::shadow_ready();
        assert!(msgs.contains(&ready), "ready must be sent on fresh reply, got {msgs:?}");
        {
            let sh = shared.lock().await;
            assert_eq!(sh.phone_key.as_deref(), Some("fresh_key_0123456789abcdef0123456"));
            assert_eq!(sh.phone_id, "new_phone_id");
        }

        // Phone connects to 8904 within 5s -> handshake round finishes cleanly.
        shared.lock().await.link.send_replace(ClipLink::Up);
        pump().await;
        // Stable Up for 61s (> 60s reset threshold) -> no startups, budget resets.
        let m = step_secs(&mut out_rx, 61).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0);

        // Drop after stable Up -> 5s debounce -> startup, then one failed round (9s)
        // must fall back to 15s backoff (budget was reset by the stable Up).
        shared.lock().await.link.send_replace(ClipLink::Down);
        pump().await;
        assert_eq!(startup_count(&step_secs(&mut out_rx, 5).await, "TEST_STARTUP"), 1);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 9).await, "TEST_STARTUP"), 2);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 15).await, "TEST_STARTUP"), 1);
        sup.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_backoff_cooldown_and_up_interrupts_cooldown() {
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let shared = make_shared(Some(control.clone()));
        let (_dead_tx, dead_rx) = watch::channel(None);
        shared.lock().await.link.send_replace(ClipLink::Pending);
        let sup = spawn_clipboard_supervisor(control, shared.clone(), "TEST_STARTUP".into(), dead_rx, None);
        pump().await;
        assert_eq!(startup_count(&drain_texts(&mut out_rx), "TEST_STARTUP"), 1);

        // Round 1 fails at t=9s -> 15s backoff.
        assert_eq!(startup_count(&step_secs(&mut out_rx, 9).await, "TEST_STARTUP"), 2);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 15).await, "TEST_STARTUP"), 1);
        // Round 2 fails after 9s -> 60s backoff.
        assert_eq!(startup_count(&step_secs(&mut out_rx, 9).await, "TEST_STARTUP"), 2);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 59).await, "TEST_STARTUP"), 0);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 1).await, "TEST_STARTUP"), 1);
        // Round 3 fails after 9s -> 5-minute cooldown (300s).
        assert_eq!(startup_count(&step_secs(&mut out_rx, 9).await, "TEST_STARTUP"), 2);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 299).await, "TEST_STARTUP"), 0);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 1).await, "TEST_STARTUP"), 1);

        // Next failure enters cooldown again; during cooldown phone self-connects to
        // 8904 (link Up) -> cooldown aborted immediately, and even long time passing
        // never sends another startup while Up.
        assert_eq!(startup_count(&step_secs(&mut out_rx, 9).await, "TEST_STARTUP"), 2);
        assert_eq!(startup_count(&step_secs(&mut out_rx, 100).await, "TEST_STARTUP"), 0);
        shared.lock().await.link.send_replace(ClipLink::Up);
        pump().await;
        let m = step_secs(&mut out_rx, 900).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0, "cooldown interrupted by self-reconnect to Up");
        sup.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_cancels_round_immediately_on_up_and_stops_on_cancel_or_dead() {
        // Case A: initial handshake in flight -> phone connects 8904 on its own -> round aborted.
        let (control, mut out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let shared = make_shared(Some(control.clone()));
        let (_dead_tx, dead_rx) = watch::channel(None);
        shared.lock().await.link.send_replace(ClipLink::Pending);
        let sup = spawn_clipboard_supervisor(control, shared.clone(), "TEST_STARTUP".into(), dead_rx, None);
        pump().await;
        assert_eq!(startup_count(&drain_texts(&mut out_rx), "TEST_STARTUP"), 1);
        advance(Duration::from_secs(1)).await;
        shared.lock().await.link.send_replace(ClipLink::Up);
        pump().await;
        let m = step_secs(&mut out_rx, 60).await;
        assert_eq!(startup_count(&m, "TEST_STARTUP"), 0, "self-connect mid-handshake cancels pending resends");
        assert!(drain_texts(&mut out_rx).is_empty());
        sup.abort();

        // Case B: cancel during 5s debounce -> no startup ever sent, task exits.
        let (control2, mut out_rx2, _in_tx2, _s2) = ControlHandle::test_control();
        let shared2 = make_shared(Some(control2.clone()));
        let (_dead2, dead_rx2) = watch::channel(None);
        shared2.lock().await.link.send_replace(ClipLink::Up);
        let (cancel2_tx, cancel2_rx) = watch::channel(false);
        shared2.lock().await.cancel = cancel2_rx;
        let sup2 = spawn_clipboard_supervisor(control2, shared2.clone(), "TEST_STARTUP".into(), dead_rx2, None);
        pump().await;
        shared2.lock().await.link.send_replace(ClipLink::Down);
        advance(Duration::from_secs(2)).await;
        pump().await;
        cancel2_tx.send_replace(true);
        pump().await;
        timeout(Duration::from_secs(1), sup2).await.expect("supervisor exits on cancel").unwrap();
        assert!(drain_texts(&mut out_rx2).is_empty());

        // Case C: control WS dead during initial startup wait -> supervisor exits promptly.
        let (control3, mut out_rx3, _in_tx3, _s3) = ControlHandle::test_control();
        let shared3 = make_shared(Some(control3.clone()));
        let (dead3_tx, dead_rx3) = watch::channel(None);
        shared3.lock().await.link.send_replace(ClipLink::Pending);
        let sup3 = spawn_clipboard_supervisor(control3, shared3, "TEST_STARTUP".into(), dead_rx3, None);
        pump().await;
        assert_eq!(drain_texts(&mut out_rx3).len(), 1);
        dead3_tx.send_replace(Some(DeadReason::Lost));
        pump().await;
        timeout(Duration::from_secs(1), sup3).await.expect("supervisor exits on dead WS").unwrap();
        assert!(drain_texts(&mut out_rx3).is_empty());
    }

    #[test]
    fn shadow_reply_parser_sanity() {
        let s = shadow_reply_json("k1234567890123456789012345678901", "iv1234567890123", "dev1");
        let parsed = clip::parse_shadow_reply(&s).unwrap();
        assert_eq!(parsed.mobile_device_id, "dev1");
        assert_eq!(parsed.key, "k1234567890123456789012345678901");
    }
}
