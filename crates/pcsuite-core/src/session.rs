//! Unified session: one control WS (10380) shared by screen, clipboard, and
//! verify-code. The phone allows only one control connection, so all features
//! multiplex over a single [`ControlHandle`]: a background task owns the WS,
//! drains an outgoing text queue, answers pings/keepalive, and broadcasts every
//! incoming text message to subscribed features.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use pcsuite_net::tcp;
use pcsuite_net::ws::{WsClient, WsFrame};
use pcsuite_proto::clip::{self, PcInfo};
use pcsuite_proto::PcIdentity;
use pcsuite_proto::screen as screenmsg;
use pcsuite_proto::screen::{AppWindow, ScreenParams};

use crate::clipboard::{self, ClipLink, ClipboardBackend, ClipboardConfig};
use crate::config;
use crate::filetrans::FileTransConfig;
use crate::screen::{AppDisplay, InputHandle};
use crate::wsconn::{open_ws, Tls};

/// One queued control-WS text message, optionally with a write-completion
/// receipt so a graceful close can wait (bounded) until it hit the socket.
#[derive(Debug)]
pub(crate) struct Outbound {
    pub(crate) text: String,
    pub(crate) ack: Option<oneshot::Sender<()>>,
}

/// Handle to the shared control channel.
#[derive(Clone)]
pub struct ControlHandle {
    out_tx: mpsc::Sender<Outbound>,
    in_tx: broadcast::Sender<String>,
    /// `(monotonic_seq, latest_reply)` for phone `SHADOW_LIKE:` announcements
    /// carrying `mobileDeviceInfo`. The sequence increments on every genuine
    /// phone reply, letting recovery distinguish this round's fresh reply from
    /// a stale cached `last_shadow`.
    shadow: watch::Sender<(u64, Option<String>)>,
}

impl ControlHandle {
    /// Queue a text message to send on the control WS.
    pub async fn send(&self, msg: impl Into<String>) -> Result<()> {
        self.out_tx
            .send(Outbound { text: msg.into(), ack: None })
            .await
            .map_err(|_| anyhow::anyhow!("control channel closed"))
    }
    /// Queue a text message and get a receiver notified once `control_task` has
    /// written it to the WS socket.
    pub(crate) async fn send_acked(&self, msg: impl Into<String>) -> Result<oneshot::Receiver<()>> {
        let (tx, rx) = oneshot::channel();
        self.out_tx
            .send(Outbound { text: msg.into(), ack: Some(tx) })
            .await
            .map_err(|_| anyhow::anyhow!("control channel closed"))?;
        Ok(rx)
    }
    /// Subscribe to incoming control-WS text messages.
    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.in_tx.subscribe()
    }
    /// The most recent retained phone `SHADOW_LIKE:` announcement, if any.
    pub fn last_shadow(&self) -> Option<String> {
        self.shadow.borrow().1.clone()
    }
    /// Watch receiver of `(seq, latest_valid_shadow_reply)`.
    pub fn shadow_seq_watch(&self) -> watch::Receiver<(u64, Option<String>)> {
        self.shadow.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn test_control() -> (
        Self,
        mpsc::Receiver<Outbound>,
        broadcast::Sender<String>,
        watch::Sender<(u64, Option<String>)>,
    ) {
        let (out_tx, out_rx) = mpsc::channel(64);
        let (in_tx, _) = broadcast::channel(128);
        let (shadow, _) = watch::channel((0, None));
        (
            Self { out_tx, in_tx: in_tx.clone(), shadow: shadow.clone() },
            out_rx,
            in_tx,
            shadow,
        )
    }
}

/// Runtime-owned state for one active clipboard arming. Lives outside
/// `Session::tasks` so disabling clipboard never touches shared-session tasks,
/// and 8904 / recovery / direction tasks are all torn down and awaited together.
struct ClipboardRuntime {
    shared: clipboard::SharedRef,
    startup_msg: String,
    cancel_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
    supervisor_task: JoinHandle<()>,
    dir_tasks: Vec<JoinHandle<()>>,
    recv: bool,
    send: bool,
}

impl ClipboardRuntime {
    fn cancel_and_abort(&self) {
        self.cancel_tx.send_replace(true);
        self.server_task.abort();
        self.supervisor_task.abort();
        for t in &self.dir_tasks {
            t.abort();
        }
    }

    async fn stop(self) {
        self.cancel_and_abort();
        let _ = self.server_task.await;
        let _ = self.supervisor_task.await;
        for t in self.dir_tasks {
            let _ = t.await;
        }
        self.shared.lock().await.outgoing = None;
    }
}

async fn start_clip_direction_tasks(
    cfg: &ClipboardConfig,
    shared: &clipboard::SharedRef,
    backend: &Arc<dyn ClipboardBackend>,
    control: &ControlHandle,
) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    let (pc_key, pc_iv) = {
        let sh = shared.lock().await;
        (sh.pc_key.clone(), sh.pc_iv.clone())
    };
    if cfg.send_to_phone {
        match clipboard::start_vdfs_server(&cfg.bind_addr, &pc_key, &pc_iv).await {
            Ok(t) => tasks.push(t),
            Err(e) => tracing::warn!(err = %e, "vdfs 5679 server unavailable (PC→phone images off)"),
        }
        tasks.push(clipboard::spawn_watcher(
            shared.clone(),
            backend.clone(),
            cfg.device_name.clone(),
        ));
    }
    if cfg.recv_from_phone {
        tasks.push(clipboard::spawn_control_listener(
            control.clone(),
            shared.clone(),
            backend.clone(),
        ));
    }
    tasks
}

/// A connected control session. Enable features; they share the one control WS.
pub struct Session {
    control: ControlHandle,
    data_ip: String,
    token: String,
    tasks: Vec<JoinHandle<()>>,
    /// Set once the control WS owner task exits — i.e. the connection is gone —
    /// saying how (see [`DeadReason`]). This is the single, transport-agnostic
    /// liveness signal (USB and LAN both ride the one 10380 control WS), surfaced
    /// to the app so it can decide whether to reconnect. Retains its value for late
    /// subscribers; an aborted task (intentional teardown) drops the sender instead,
    /// which the FFI distinguishes via its own stop flag.
    dead_rx: watch::Receiver<Option<DeadReason>>,
    /// Clipboard 8904 link state (see [`ClipLink`]); `Off` until
    /// [`Session::enable_clipboard`]. Outlives any one clipboard arming, so a
    /// watcher subscribed at connect sees every change.
    clip_link: watch::Sender<ClipLink>,
    clipboard: tokio::sync::Mutex<Option<ClipboardRuntime>>,
}

/// How a session ended. The app treats the two very differently: a link that
/// dropped is worth reconnecting to, a session the phone ended is not — the user
/// chose that on the phone, and dialling straight back in would undo it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadReason {
    /// The phone ended it on purpose: it sent a WebSocket close frame, or the
    /// literal `"close"` text the official apps use for a graceful disconnect.
    Closed,
    /// The link went away under us: cable out, Wi-Fi gone, phone died, keepalive
    /// send failed, or the phone went silent and stopped answering `/test`.
    Lost,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.clip_link.send_replace(ClipLink::Off);
        if let Ok(mut slot) = self.clipboard.try_lock() {
            if let Some(rt) = slot.take() {
                rt.cancel_and_abort();
            }
        }
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The newest encryption-protocol version (`enpVer` in the phone's `/version`
/// reply) this app speaks. The official 7.0.6 desktop has the same ceiling
/// (`UPGRADE.ENP_MIN_VERSION`) and refuses a phone above it with "update the
/// desktop" (`PC_NEED_UPDATE`). We only warn: nothing says which part a newer
/// version changes, and refusing could block a connection that would work.
const ENP_MAX_VERSION: i64 = 1;

/// `data.enpVer` from a `/version` reply.
fn enp_ver(resp: &str) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_str(resp).ok()?;
    v.get("data")?.get("enpVer")?.as_i64()
}

/// The two control-HTTP calls the official desktop makes on 10380 **before** opening
/// the control WS — `checkVersion` then `checkBaseInfo` (Electron
/// `websocket-manager.connect_device2`, confirmed against the official Windows service
/// log). Best-effort: both are logged and never fatal, since the WS is what carries
/// the session.
///
/// Worth doing for a connect the *phone* asked for: it is waiting for its own app to
/// see a complete handshake, and `/base-info`'s `pc_name` is also what the phone's
/// 「已连接 "<PC>"」 card reads.
pub async fn pre_ws_probe(data_ip: &str, token: &str, conn_id: &str) {
    let body = serde_json::json!({
        "version": "6.0.1",
        "connBaseVersionCode": 3082,
        "pcSuiteVersionCode": 60011,
        "timestamp": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
        "connectionId": conn_id,
        "pcDeviceId": config::clip_pc_id(),
        "token": token,
        "isAutoConnect": false,
    });
    match crate::mdfs::post_version(data_ip, token, &body).await {
        Ok(resp) => {
            tracing::info!(resp = %resp.chars().take(80).collect::<String>(), "/version");
            if let Some(v) = enp_ver(&resp).filter(|v| *v > ENP_MAX_VERSION) {
                tracing::warn!(
                    enp_ver = v,
                    "phone speaks a newer encryption protocol than this app (enpVer > {ENP_MAX_VERSION}); \
                     the official desktop refuses such a phone and asks for an update — expect this connection to fail"
                );
            }
        }
        Err(e) => tracing::info!(err = %format!("{e:#}"), "/version (best effort)"),
    }
    let id = config::default_identity();
    // The full PC device id when we have one (account mode derives it from the
    // hardware ids); the clipboard short id is only a fallback.
    let pc_device_id = crate::cloud::pc_device_id().unwrap_or_else(|_| config::clip_pc_id());
    match crate::device::announce_connect_info(
        data_ip,
        token,
        &pc_device_id,
        &id.open_id,
        &id.pc_mac,
    )
    .await
    {
        Ok(info) => tracing::info!(
            phone = %info.mobile_device_name,
            android = %info.android_version,
            "/base-info"
        ),
        Err(e) => tracing::info!(err = %format!("{e:#}"), "/base-info (best effort)"),
    }
}

impl Session {
    /// Open the shared control WS on `data_ip` with `token`.
    pub async fn connect(data_ip: &str, token: &str) -> Result<Session> {
        let subproto = format!("{},{}", config::SUBPROTOCOL_BASE, token);
        let ws = open_ws(data_ip, 10380, "/ws/heart-beat", &subproto, token, 6)
            .await
            .context("control WS")?;
        tracing::info!("control WS 101 (shared session)");
        let (out_tx, out_rx) = mpsc::channel::<Outbound>(64);
        let (in_tx, _) = broadcast::channel::<String>(128);
        let (shadow, _) = watch::channel((0, None));
        let control = ControlHandle {
            out_tx,
            in_tx: in_tx.clone(),
            shadow: shadow.clone(),
        };
        let (dead_tx, dead_rx) = watch::channel(None);
        let task = tokio::spawn(control_task(
            ws,
            out_rx,
            in_tx,
            shadow,
            dead_tx,
            data_ip.to_string(),
        ));
        Ok(Session {
            control,
            data_ip: data_ip.to_string(),
            token: token.to_string(),
            tasks: vec![task],
            dead_rx,
            clip_link: watch::channel(ClipLink::Off).0,
            clipboard: tokio::sync::Mutex::new(None),
        })
    }

    /// Answer a phone connection-center request (`connectCenterResult:` with the same
    /// `msgId`); `code` 0 means done. The phone's card waits on this — without it the
    /// button it lit up never settles.
    pub async fn reply_connect_center(
        &self,
        name: &str,
        msg_id: &str,
        code: i64,
        reason: &str,
    ) -> Result<()> {
        self.control
            .send(screenmsg::connect_center_result(name, msg_id, code, reason))
            .await
    }

    /// A clone of the control handle.
    pub fn control(&self) -> ControlHandle {
        self.control.clone()
    }

    /// Gracefully end the whole session: send the literal text `"close"` on the
    /// shared control WS before this session is dropped, exactly as the official
    /// desktop app does on a user-initiated disconnect (`ws.send("close")`). The
    /// phone runs its full PC-disconnect cleanup on it. Bounded: waits up to 800 ms
    /// for `control_task`'s socket-write completion receipt (falls back to just
    /// returning on timeout / closed link), so teardown never hangs on a dead link.
    /// Does NOT disable clipboard by itself — disabling the feature uses
    /// [`Session::disable_clipboard`] (which never sends `"close"`).
    pub async fn graceful_disconnect(&self) {
        // Bound BOTH queueing (`send_acked`) and the write receipt so a full
        // control queue can never stall Swift's serial teardown past 800 ms.
        let _ = timeout(Duration::from_millis(800), async {
            if let Ok(ack_rx) = self.control.send_acked("close").await {
                let _ = ack_rx.await;
            }
        })
        .await;
        tracing::info!("[control] sent \"close\" (graceful disconnect, official-app parity)");
    }

    /// Backwards-compatible alias for [`Session::graceful_disconnect`] (whole-
    /// session `"close"`). Prefer `disable_clipboard` for turning the feature off.
    pub async fn shutdown_clipboard(&self) {
        self.graceful_disconnect().await;
    }

    /// The phone's `mobileDeviceId` if it has already been learned from a retained
    /// SHADOW reply (e.g. a running clipboard handshake or an earlier `phone_info`),
    /// without sending anything on the wire. Lets a feature that needs the device id
    /// (e.g. the `/base-info` device query) reuse it instead of re-announcing a
    /// `startup` — which would rotate the clipboard keys mid-session.
    pub fn known_device_id(&self) -> Option<String> {
        self.control
            .last_shadow()
            .as_deref()
            .and_then(clip::parse_shadow_reply)
            .map(|s| s.mobile_device_id)
            .filter(|id| !id.is_empty())
    }

    /// A receiver for the session-death signal: it reads `Some(reason)` once the
    /// control WS owner task has exited (connection gone). The app polls this to
    /// drive reconnection. Cloned so each consumer awaits independently.
    pub fn dead_signal(&self) -> watch::Receiver<Option<DeadReason>> {
        self.dead_rx.clone()
    }

    /// A receiver for the clipboard's 8904 link state.
    pub fn clip_link(&self) -> watch::Receiver<ClipLink> {
        self.clip_link.subscribe()
    }

    /// Discover the connected phone's `mobileDeviceId` (and its vdfs session key/iv)
    /// by sending a SHADOW_LIKE `startup` and reading the phone's announcement. These
    /// are the routing inputs for the mdfs file API ([`crate::mdfs`]) and the vdfs
    /// download plane. Only `startup` is sent (no `ready`), so the phone does not
    /// reverse-connect to the 8904 relay — this is safe for a browse-only session.
    pub async fn phone_info(
        &self,
        pc_ip: &str,
        connect_type: &str,
        identity: &PcIdentity,
    ) -> Result<clip::PhoneSession> {
        let mut rx = self.control.subscribe();
        let (key, iv) = clipboard::rand_clip_keys();
        let pc_id = config::clip_pc_id();
        let pcinfo = PcInfo {
            ip: pc_ip,
            pc_device_id: &pc_id,
            pc_device_name: &identity.device_name,
            key: &key,
            iv: &iv,
            account_open_id: &identity.open_id,
            account_name: config::CLIP_NICK,
            connect_type,
        };
        self.control.send(clip::shadow_startup(&pcinfo, 8904, 5679)).await?;

        // The phone may have announced before we subscribed; the session retains it.
        if let Some(sess) = self
            .control
            .last_shadow()
            .as_deref()
            .and_then(clip::parse_shadow_reply)
            .filter(|s| !s.mobile_device_id.is_empty())
        {
            return Ok(sess);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                anyhow::bail!("no phone SHADOW info within 10s (is the device connected?)");
            }
            match timeout(remaining, rx.recv()).await {
                Ok(Ok(text)) => {
                    if let Some(sess) =
                        clip::parse_shadow_reply(&text).filter(|s| !s.mobile_device_id.is_empty())
                    {
                        return Ok(sess);
                    }
                }
                Ok(Err(_)) => anyhow::bail!("control channel closed before phone info"),
                Err(_) => anyhow::bail!("timeout waiting for phone info"),
            }
        }
    }

    /// Enable SMS verify-code relay.
    pub fn enable_verify<F>(&mut self, on_code: F)
    where
        F: Fn(&str, &str) + Send + 'static,
    {
        let control = self.control.clone();
        self.tasks
            .push(tokio::spawn(crate::verify::verify_feature(control, on_code)));
    }

    /// Enable phone notification relay; `on_notify` fires for each forwarded
    /// notification.
    pub fn enable_notify<F>(&mut self, on_notify: F)
    where
        F: Fn(&pcsuite_proto::notify::Notification) + Send + 'static,
    {
        let control = self.control.clone();
        self.tasks
            .push(tokio::spawn(crate::notify::notify_feature(control, on_notify)));
    }

    /// Enable the phone→PC「快传」receiver; `on_event` fires for each batch step
    /// (started / done / failed / cancelled). Shares the one control WS.
    pub fn enable_file_trans<F>(&mut self, cfg: FileTransConfig, on_event: F)
    where
        F: Fn(crate::filetrans::FileTransEvent) + Send + 'static,
    {
        let control = self.control.clone();
        self.tasks
            .push(tokio::spawn(crate::filetrans::filetrans_feature(control, cfg, on_event)));
    }

    /// Enable text clipboard sync (8904 relay + SHADOW_LIKE over the shared WS).
    /// Idempotent: re-enabling with the same `recv`/`send` is a no-op; changing
    /// only the directions reuses the 8904 listener, live connection, PC key/iv
    /// and single recovery supervisor (no new `startup` is sent).
    pub async fn enable_clipboard(
        &self,
        cfg: ClipboardConfig,
        backend: Arc<dyn ClipboardBackend>,
    ) -> Result<()> {
        let mut slot = self.clipboard.lock().await;
        if let Some(rt) = slot.as_mut() {
            if rt.recv == cfg.recv_from_phone && rt.send == cfg.send_to_phone {
                return Ok(());
            }
            for t in rt.dir_tasks.drain(..) {
                t.abort();
                let _ = t.await;
            }
            {
                let mut sh = rt.shared.lock().await;
                sh.apply_incoming = cfg.recv_from_phone;
            }
            rt.dir_tasks = start_clip_direction_tasks(&cfg, &rt.shared, &backend, &self.control).await;
            rt.recv = cfg.recv_from_phone;
            rt.send = cfg.send_to_phone;
            tracing::info!(recv = rt.recv, send = rt.send, startup_len = rt.startup_msg.len(), "clipboard direction updated");
            return Ok(());
        }

        let (pc_key, pc_iv) = clipboard::rand_clip_keys();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let listener = TcpListener::bind(format!("{}:8904", cfg.bind_addr))
            .await
            .with_context(|| format!("bind {}:8904", cfg.bind_addr))?;
        tracing::info!(bind = %cfg.bind_addr, "8904 relay listening");
        let shared = clipboard::new_shared(
            pc_key.clone(),
            pc_iv.clone(),
            cfg.vdfs_fetch_host.clone(),
            cfg.vdfs_fetch_port,
            cfg.recv_from_phone,
            self.clip_link.clone(),
            Some(self.control.clone()),
            cancel_rx,
        );

        let pc_id = config::clip_pc_id();
        let pcinfo = PcInfo {
            ip: &cfg.pc_ip,
            pc_device_id: &pc_id,
            pc_device_name: &cfg.device_name,
            key: &pc_key,
            iv: &pc_iv,
            account_open_id: &cfg.open_id,
            account_name: config::CLIP_NICK,
            connect_type: &cfg.connect_type,
        };
        let startup_msg = clip::shadow_startup(&pcinfo, 8904, 5679);
        // Over Wi-Fi / Tailscale, pass the phone IP so a failed round can poke 8903
        // to clear any stale vdfs record for this Mac's IP before re-handshaking.
        let vdfs_reset_host = (cfg.connect_type != "USB").then(|| cfg.data_ip.clone());

        self.clip_link.send_replace(ClipLink::Pending);
        let server_task = clipboard::spawn_8904_server(listener, shared.clone(), backend.clone());
        let supervisor_task = clipboard::spawn_clipboard_supervisor(
            self.control.clone(),
            shared.clone(),
            startup_msg.clone(),
            self.dead_rx.clone(),
            vdfs_reset_host,
        );
        let dir_tasks = start_clip_direction_tasks(&cfg, &shared, &backend, &self.control).await;

        *slot = Some(ClipboardRuntime {
            shared,
            startup_msg,
            cancel_tx,
            server_task,
            supervisor_task,
            dir_tasks,
            recv: cfg.recv_from_phone,
            send: cfg.send_to_phone,
        });
        Ok(())
    }

    /// Disable clipboard sync ONLY: stops the 8904 server, recovery coordinator
    /// and direction tasks, awaits all of them so ports 8904/5679 are free on
    /// return, clears the relay route and publishes `ClipLink::Off`. Never sends
    /// `"close"` on the shared control WS, so the session itself stays alive.
    /// Idempotent — calling when disabled returns `Ok(())`.
    pub async fn disable_clipboard(&self) -> Result<()> {
        let mut slot = self.clipboard.lock().await;
        if let Some(rt) = slot.take() {
            rt.stop().await;
        }
        self.clip_link.send_replace(ClipLink::Off);
        Ok(())
    }

    /// Whether a clipboard runtime is currently active. Read under the session
    /// lock (callers holding `self.session` mutex) to avoid lock-outside atomic
    /// races with `enable_clipboard` / `disable_clipboard`.
    pub async fn has_active_clipboard(&self) -> bool {
        self.clipboard.lock().await.is_some()
    }

    /// Enable screen mirroring; returns a [`ScreenStream`] of raw HEVC frames.
    pub async fn enable_screen(&mut self, params: ScreenParams) -> Result<ScreenStream> {
        self.enable_screen_from(params, 1).await
    }

    /// Enable mirroring, saying who asked: `source` 1 = this PC, **2 = the phone's
    /// connection center** (the official desktop sends `req_authrity{"source":2}` when
    /// answering an `openVivoScreen` request).
    pub async fn enable_screen_from(
        &mut self,
        params: ScreenParams,
        source: i64,
    ) -> Result<ScreenStream> {
        self.control.send(screenmsg::req_authrity(source)).await?;

        let mut opened = false;
        for _ in 0..25 {
            if tcp::port_open(&self.data_ip, 10381, Duration::from_secs(1)).await {
                opened = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        if !opened {
            anyhow::bail!("10381 did not open (screen-record permission?)");
        }

        let mut video =
            open_ws(&self.data_ip, 10381, "/mirror/screen", config::SUBPROTOCOL_BASE, &self.token, 6)
                .await
                .context("mirror WS")?;
        video.send_text(&screenmsg::screen_start(&params)).await?;
        tracing::info!("mirror WS 101; SCREEN_START sent");

        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        // AAC packets, when `no_audio:false`. Small: one packet is 1024 samples
        // (~23ms) of ~96kbps audio, so 64 is well over a second of slack — and the
        // sender drops rather than blocks, so a stalled consumer can't hold up video.
        let (audio_tx, audio) = mpsc::channel::<Vec<u8>>(64);
        // Privacy/lock events, fed by BOTH the mirror WS (`DEVICE_INFO:is_lock`) and,
        // when it opens, /mirror/control (`NOTIFY_PASS`). One channel → the UI sees a
        // single privacy/lock stream regardless of which surface the phone reports on.
        let (evt_tx, events) = mpsc::channel::<String>(16);
        let mut tasks = vec![tokio::spawn(crate::screen::video_loop(
            video,
            tx,
            audio_tx,
            evt_tx.clone(),
            self.data_ip.clone(),
            params.frame_with_time,
        ))];

        let (input, cursor, bg_cast) = match open_ws(
            &self.data_ip,
            10381,
            "/mirror/control",
            config::SUBPROTOCOL_BASE,
            &self.token,
            3,
        )
        .await
        {
            Ok(ws) => {
                tracing::info!("control-input WS 101 (/mirror/control)");
                let ic = crate::screen::setup_input(ws, evt_tx.clone());
                tasks.extend(ic.tasks);
                (Some(ic.handle), ic.cursor, ic.bg_cast)
            }
            Err(e) => {
                tracing::warn!(err = %e, "control-input channel unavailable (view-only)");
                (None, crate::screen::closed_events(), crate::screen::closed_events())
            }
        };

        Ok(ScreenStream {
            frames: rx,
            audio,
            input,
            events,
            cursor,
            bg_cast,
            tasks,
        })
    }

    /// Open an app window (独立窗口): the phone moves `win.package` onto a virtual
    /// display of its own and streams it here on `/mirror/app_screens`, one WS per
    /// window. Needs mirroring running: the phone only injects input into app
    /// windows through the mirror's `/mirror/control` (see
    /// [`InputHandle::for_session`]), and 10381 is only open while it runs.
    pub async fn open_app_window(&self, params: ScreenParams, win: AppWindow) -> Result<AppWindowStream> {
        let mut ws =
            open_ws(&self.data_ip, 10381, "/mirror/app_screens", config::SUBPROTOCOL_BASE, &self.token, 3)
                .await
                .context("app window WS")?;
        ws.send_text(&screenmsg::screen_start_app(&params, &win)).await?;
        tracing::info!(package = %win.package, win_id = %win.win_id, "app window WS 101; SCREEN_START sent");
        let (tx, frames) = mpsc::channel::<Vec<u8>>(256);
        let (info_tx, display) = watch::channel(None);
        let task = tokio::spawn(crate::screen::app_video_loop(ws, tx, info_tx, params.frame_with_time));
        Ok(AppWindowStream { frames, display, task })
    }
}

/// One app window's frames, from [`Session::open_app_window`]. Dropping it
/// closes the window's WS, which closes the window on the phone.
pub struct AppWindowStream {
    frames: mpsc::Receiver<Vec<u8>>,
    display: watch::Receiver<Option<AppDisplay>>,
    task: JoinHandle<()>,
}

impl Drop for AppWindowStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AppWindowStream {
    /// Await the next raw frame; `None` once the phone closed the window.
    pub async fn next_frame(&mut self) -> Option<Vec<u8>> {
        self.frames.recv().await
    }
    /// The window's virtual display, once the phone has reported it.
    pub fn display(&self) -> Option<AppDisplay> {
        *self.display.borrow()
    }
    /// A receiver of the same, to read without holding the stream (whose owner
    /// is usually parked in [`Self::next_frame`]).
    pub fn display_watch(&self) -> watch::Receiver<Option<AppDisplay>> {
        self.display.clone()
    }
}

/// Raw HEVC frame stream + input handle from [`Session::enable_screen`].
pub struct ScreenStream {
    frames: mpsc::Receiver<Vec<u8>>,
    audio: mpsc::Receiver<Vec<u8>>,
    input: Option<InputHandle>,
    events: mpsc::Receiver<String>,
    cursor: mpsc::Receiver<String>,
    bg_cast: mpsc::Receiver<String>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ScreenStream {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl ScreenStream {
    /// Await the next raw HEVC frame.
    pub async fn next_frame(&mut self) -> Option<Vec<u8>> {
        self.frames.recv().await
    }
    /// A cloneable input handle, if the control-input channel opened.
    pub fn input(&self) -> Option<InputHandle> {
        self.input.clone()
    }
    /// Await the next privacy/secure-screen event token (e.g. `password`,
    /// `safety`, `lockScreen`, `clear`), or `None` once the channel ends.
    pub async fn next_event(&mut self) -> Option<String> {
        self.events.recv().await
    }
    /// Take ownership of the privacy-event receiver (leaving a closed one), so a
    /// caller can poll privacy events on a thread separate from frame polling
    /// without the two contending for one lock.
    pub fn take_events(&mut self) -> mpsc::Receiver<String> {
        std::mem::replace(&mut self.events, crate::screen::closed_events())
    }
    /// Take ownership of the IME-caret receiver (leaving a closed one).
    pub fn take_cursor(&mut self) -> mpsc::Receiver<String> {
        std::mem::replace(&mut self.cursor, crate::screen::closed_events())
    }
    /// Take ownership of the audio receiver (leaving a closed one), so playback
    /// can be pumped on its own thread. Each item is one **ADTS-framed AAC**
    /// packet exactly as the phone sent it (7-byte header + access unit); the
    /// header carries the sample rate and channel count.
    pub fn take_audio(&mut self) -> mpsc::Receiver<Vec<u8>> {
        std::mem::replace(&mut self.audio, crate::screen::closed_frames())
    }
    /// Take ownership of the `BG_CAST:` receiver (leaving a closed one): each
    /// item is a message body — the phone's foreground app, or app-window news.
    pub fn take_bg_cast(&mut self) -> mpsc::Receiver<String> {
        std::mem::replace(&mut self.bg_cast, crate::screen::closed_events())
    }
}

/// How long the phone may say nothing on the control WS before we ask whether it
/// is still there, and how long that question gets. The official desktop waits
/// 30 s (`MobileDevice.initHeartBeatTimeoutHandlerTimer`; 3 s for its
/// `testPhoneNetStatus`), which leaves the menu saying "connected" for half a
/// minute after the phone is gone. A live phone speaks every ~3 s, and the probe
/// keeps a quiet one connected, so 10 s costs nothing but the odd `/test`.
const SILENCE_PROBE_AFTER: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Ask the phone's `/test` route whether it is reachable. `/test` is the one 10380
/// route the phone serves without a token; any other route asked without one makes
/// it end the whole session.
fn spawn_silence_probe(host: String) -> JoinHandle<std::result::Result<(), String>> {
    tokio::spawn(async move {
        let req = crate::mdfs::raw_request(&host, "", "", "GET", "/test", None);
        match timeout(PROBE_TIMEOUT, req).await {
            Ok(Ok((200, _))) => Ok(()),
            Ok(Ok((status, _))) => Err(format!("/test -> HTTP {status}")),
            Ok(Err(e)) => Err(format!("/test: {e:#}")),
            Err(_) => Err(format!("/test: no answer in {}s", PROBE_TIMEOUT.as_secs())),
        }
    })
}

/// The control-WS owner: read+broadcast incoming, drain+send outgoing, keepalive.
/// Every exit path means the connection is gone, so it sets `dead_tx` on the way
/// out — the one liveness signal the app watches to decide about reconnecting —
/// saying whether the phone ended it or the link dropped. (If the task is aborted
/// during an intentional teardown the send never runs and `dead_tx` simply drops,
/// which the FFI watcher ignores via its own stop flag.)
async fn control_task(
    mut ws: WsClient<Tls>,
    mut out_rx: mpsc::Receiver<Outbound>,
    in_tx: broadcast::Sender<String>,
    shadow: watch::Sender<(u64, Option<String>)>,
    dead_tx: watch::Sender<Option<DeadReason>>,
    probe_host: String,
) {
    let mut last_ka = Instant::now();
    // A phone that drops off the network sends nothing, and our keepalives keep
    // landing in the local send buffer, so the read/write checks below can take
    // minutes to notice (112 s seen) while the app still says "connected". Like
    // the official desktop: after SILENCE_PROBE_AFTER with nothing from the phone,
    // ask its `/test` route; give up only when that fails too. A phone that is
    // merely quiet answers, and buys another SILENCE_PROBE_AFTER.
    let mut quiet_since = Instant::now();
    let mut probe: Option<(Instant, JoinHandle<std::result::Result<(), String>>)> = None;
    // The phone announces a deliberate disconnect the same way we do (see
    // `graceful_disconnect`): a `"close"` text, then the socket goes. Remember it
    // so the exit that follows is attributed to the phone, not the network.
    let mut peer_said_close = false;
    let mut last_text = String::new();
    // For the exit log: which path declared the link gone, with the I/O error,
    // and how long the phone had been silent by then. The phone has been seen to
    // end idle Wi-Fi sessions with nothing else to go on.
    let why: String;
    let mut last_rx = Instant::now();
    let reason = 'run: loop {
        let got = timeout(Duration::from_millis(200), ws.recv()).await;
        if matches!(got, Ok(Ok(_))) {
            last_rx = Instant::now();
            quiet_since = last_rx;
        }
        match got {
            Ok(Ok(WsFrame::Text(t))) => {
                if t.trim().eq_ignore_ascii_case("close") {
                    peer_said_close = true;
                }
                // Retain only genuine phone announcements (the ones carrying
                // mobileDeviceInfo). Anything else that starts with the prefix —
                // e.g. an echo of our own startup/ready — would overwrite the good
                // reply and starve known_device_id() hours later.
                if t.starts_with("SHADOW_LIKE:") && clip::parse_shadow_reply(&t).is_some() {
                    shadow.send_modify(|(seq, cur)| {
                        *seq = seq.saturating_add(1);
                        *cur = Some(t.clone());
                    });
                }
                // File-transfer debugging: surface any file-share related frame
                // verbatim (matched or not) so a phone-initiated「快传」that our
                // parser doesn't recognize still shows up in the log.
                if (t.contains("FILE") || t.contains("TRANS"))
                    && !t.starts_with(clip::CLIPBOARD_TEXT_PREFIX)
                {
                    tracing::info!("[control] file-related frame: {}", &t[..t.len().min(500)]);
                }
                last_text = t.chars().take(120).collect();
                let _ = in_tx.send(t);
            }
            Ok(Ok(WsFrame::Ping(p))) => {
                if let Err(e) = ws.send_pong(&p).await {
                    why = format!("pong send failed: {e} ({:?})", e.kind());
                    break 'run DeadReason::Lost;
                }
            }
            Ok(Ok(WsFrame::Close)) => {
                why = "close frame from the phone".into();
                break 'run DeadReason::Closed;
            }
            // The phone only sends text and pings here. Anything else would mean
            // the reader lost its place in the stream: `recv` is not
            // cancellation-safe, and the timeout above cancels it.
            Ok(Ok(WsFrame::Binary(b))) => {
                tracing::warn!(
                    len = b.len(),
                    head = %hex::encode(&b[..b.len().min(32)]),
                    "[control] unexpected binary frame"
                );
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                why = format!("read failed: {e} ({:?})", e.kind());
                break 'run DeadReason::Lost;
            }
            Err(_) => {} // recv timeout -> flush outgoing + keepalive
        }
        loop {
            match out_rx.try_recv() {
                Ok(item) => {
                    if let Err(e) = ws.send_text(&item.text).await {
                        why = format!("send failed: {e} ({:?})", e.kind());
                        break 'run DeadReason::Lost;
                    }
                    if let Some(ack) = item.ack {
                        let _ = ack.send(());
                    }
                }
                Err(_) => break,
            }
        }
        if last_ka.elapsed() >= Duration::from_secs(3) {
            if let Err(e) = ws.send_text(screenmsg::KEEPALIVE).await {
                why = format!("keepalive send failed: {e} ({:?})", e.kind());
                break 'run DeadReason::Lost;
            }
            last_ka = Instant::now();
        }
        if probe.as_ref().is_some_and(|(_, h)| h.is_finished()) {
            let (started, h) = probe.take().expect("checked above");
            let silent_s = quiet_since.elapsed().as_secs();
            match h.await {
                Ok(Ok(())) => {
                    tracing::info!(silent_s, "[control] phone quiet, but /test answered");
                    quiet_since = Instant::now();
                }
                // The phone spoke while the probe was out: it is there after all.
                Ok(Err(_)) | Err(_) if last_rx > started => {}
                Ok(Err(e)) => {
                    why = format!("phone silent {silent_s}s and {e}");
                    break 'run DeadReason::Lost;
                }
                Err(e) => {
                    why = format!("phone silent {silent_s}s and the /test probe died: {e}");
                    break 'run DeadReason::Lost;
                }
            }
        }
        if probe.is_none() && quiet_since.elapsed() >= SILENCE_PROBE_AFTER {
            probe = Some((Instant::now(), spawn_silence_probe(probe_host.clone())));
        }
    };
    if let Some((_, h)) = probe {
        h.abort();
    }
    let reason = if peer_said_close { DeadReason::Closed } else { reason };
    // Control WS is gone — report the disconnect to whoever is watching. The
    // last frame is logged so a phone-side disconnect we don't recognise yet can
    // be identified from the log rather than a capture.
    tracing::info!(
        ?reason,
        why = %why,
        phone_silent_ms = last_rx.elapsed().as_millis() as u64,
        last_frame = %last_text,
        "[control] WS ended"
    );
    let _ = dead_tx.send(Some(reason));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enp_ver_from_version_reply() {
        // Today's reply from the user's phone (PCSuite 7.0.0.07).
        let resp = r#"{"code":"0000","data":{"connBaseVersionCode":3134,"enpVer":1,"isAutoConnect":true,"pcSuiteVersionCode":70007,"version":"7.0.0.07"},"msg":"success"}"#;
        assert_eq!(enp_ver(resp), Some(1));
        assert_eq!(enp_ver(r#"{"code":"0000","data":{"enpVer":2}}"#), Some(2));
        // Older phones don't send it; nothing to warn about.
        assert_eq!(enp_ver(r#"{"code":"0000","data":{"version":"6.0.0.11"}}"#), None);
        assert_eq!(enp_ver("not json"), None);
    }

    use crate::clipboard::testutil::TestBackend;
    use std::sync::Arc;
    use tokio::time::timeout;

    static PORT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_session() -> (Session, mpsc::Receiver<Outbound>, watch::Sender<Option<DeadReason>>) {
        let (control, out_rx, _in_tx, _shadow_tx) = ControlHandle::test_control();
        let (dead_tx, dead_rx) = watch::channel(None);
        let s = Session {
            control,
            data_ip: "127.0.0.1".into(),
            token: "tok".into(),
            tasks: Vec::new(),
            dead_rx,
            clip_link: watch::channel(ClipLink::Off).0,
            clipboard: tokio::sync::Mutex::new(None),
        };
        (s, out_rx, dead_tx)
    }

    fn clip_cfg(recv: bool, send: bool) -> ClipboardConfig {
        ClipboardConfig {
            data_ip: "127.0.0.1".into(),
            pc_ip: "127.0.0.1".into(),
            bind_addr: "127.0.0.1".into(),
            token: "tok".into(),
            open_id: "open-id".into(),
            device_name: "TestMac".into(),
            connect_type: "WLAN".into(),
            vdfs_fetch_host: "127.0.0.1".into(),
            vdfs_fetch_port: 10382,
            recv_from_phone: recv,
            send_to_phone: send,
        }
    }

    fn drain(out_rx: &mut mpsc::Receiver<Outbound>) -> Vec<String> {
        let mut v = Vec::new();
        while let Ok(item) = out_rx.try_recv() {
            v.push(item.text);
        }
        v
    }

    #[tokio::test]
    async fn clipboard_enable_disable_idempotent_direction_and_ports() {
        let _port_guard = PORT_LOCK.lock().await;
        let (s, mut out_rx, _dead_tx) = test_session();
        let backend_dyn: Arc<dyn ClipboardBackend> = TestBackend::with_text("seed");

        // Not enabled yet -> 8904 bindable, link Off.
        assert_eq!(*s.clip_link.borrow(), ClipLink::Off);
        assert!(!s.has_active_clipboard().await);
        drop(TcpListener::bind("127.0.0.1:8904").await.unwrap());

        // Initial enable binds 8904 and starts handshake.
        s.enable_clipboard(clip_cfg(true, true), backend_dyn.clone()).await.unwrap();
        assert!(s.has_active_clipboard().await);
        assert_ne!(*s.clip_link.borrow(), ClipLink::Off);
        assert!(TcpListener::bind("127.0.0.1:8904").await.is_err(), "8904 must be bound while enabled");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let first_msgs = drain(&mut out_rx);
        assert!(first_msgs.iter().any(|m| m.starts_with("SHADOW_LIKE:") && m != "close"));
        assert!(!first_msgs.iter().any(|m| m == "close"));

        // Repeat enable with same directions -> no-op (no new startup, no new tasks).
        s.enable_clipboard(clip_cfg(true, true), backend_dyn.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(drain(&mut out_rx).is_empty(), "idempotent enable must not resend startup");
        assert!(s.tasks.is_empty(), "clipboard tasks must live in ClipboardRuntime, not self.tasks");

        // Direction-only change: send off -> 5679 released, 8904 kept, no startup resend.
        s.enable_clipboard(clip_cfg(true, false), backend_dyn.clone()).await.unwrap();
        assert!(TcpListener::bind("127.0.0.1:8904").await.is_err(), "8904 listener reused across direction switch");
        drop(TcpListener::bind("127.0.0.1:5679").await.unwrap());
        assert!(s.clipboard.lock().await.as_ref().unwrap().shared.lock().await.apply_incoming);

        // Direction change: recv off, send on -> apply_incoming=false, 5679 back.
        s.enable_clipboard(clip_cfg(false, true), backend_dyn.clone()).await.unwrap();
        assert!(!s.clipboard.lock().await.as_ref().unwrap().shared.lock().await.apply_incoming);
        assert!(TcpListener::bind("127.0.0.1:5679").await.is_err(), "5679 rebound when send_to_phone=true");
        tokio::time::sleep(Duration::from_millis(120)).await;
        let dir_msgs = drain(&mut out_rx);
        assert!(!dir_msgs.iter().any(|m| m.starts_with("SHADOW_LIKE:")), "direction switch must not send startup/ready");
        assert!(!dir_msgs.iter().any(|m| m == "close"));

        // Disable -> awaits tasks, releases ports immediately, Off, never sends "close".
        s.disable_clipboard().await.unwrap();
        assert!(!s.has_active_clipboard().await);
        assert_eq!(*s.clip_link.borrow(), ClipLink::Off);
        drop(TcpListener::bind("127.0.0.1:8904").await.unwrap());
        drop(TcpListener::bind("127.0.0.1:5679").await.unwrap());
        assert!(!drain(&mut out_rx).iter().any(|m| m == "close"), "disable_clipboard must never send close");

        // Repeat disable is idempotent; repeated enable/disable cycles leak nothing.
        s.disable_clipboard().await.unwrap();
        assert_eq!(*s.clip_link.borrow(), ClipLink::Off);
        for i in 0..4 {
            s.enable_clipboard(clip_cfg(i % 2 == 0, i % 2 == 1), backend_dyn.clone()).await.unwrap();
            assert!(s.has_active_clipboard().await);
            s.disable_clipboard().await.unwrap();
            assert!(!s.has_active_clipboard().await);
            assert_eq!(*s.clip_link.borrow(), ClipLink::Off);
            drop(TcpListener::bind("127.0.0.1:8904").await.unwrap());
            drain(&mut out_rx);
        }
        assert!(s.tasks.is_empty());
    }

    #[tokio::test]
    async fn session_drop_aborts_clipboard_runtime_and_sets_off() {
        let _port_guard = PORT_LOCK.lock().await;
        let (s, _out_rx, _dead_tx) = test_session();
        let mut link_rx = s.clip_link.subscribe();
        let backend: Arc<dyn ClipboardBackend> = TestBackend::with_text("seed");
        s.enable_clipboard(clip_cfg(true, true), backend).await.unwrap();
        drop(s);
        assert_eq!(*link_rx.borrow_and_update(), ClipLink::Off, "Session::drop publishes Off");

        // Aborted listener task drops socket asynchronously -> becomes bindable promptly.
        let mut rebound = false;
        for _ in 0..50 {
            if let Ok(l) = TcpListener::bind("127.0.0.1:8904").await {
                drop(l);
                rebound = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rebound, "8904 released after Session drop");
    }

    #[tokio::test]
    async fn graceful_disconnect_sends_close_with_bounded_wait() {
        // 1. Healthy writer: ack receipt resolves immediately without fixed 800ms sleep.
        let (s, mut out_rx, _dead_tx) = test_session();
        let writer = tokio::spawn(async move {
            while let Some(item) = out_rx.recv().await {
                if item.text == "close" {
                    if let Some(ack) = item.ack {
                        let _ = ack.send(());
                    }
                    return true;
                }
            }
            false
        });
        let started = tokio::time::Instant::now();
        timeout(Duration::from_millis(500), s.graceful_disconnect()).await.unwrap();
        assert!(timeout(Duration::from_millis(500), writer).await.unwrap().unwrap());
        assert!(started.elapsed() < Duration::from_millis(450), "ack path should not wait full timeout");

        // 2. Stalled writer (out_rx never drained): bounded by ~800ms, never hangs.
        let (s2, _out_rx2, _dead_tx2) = test_session();
        let started2 = tokio::time::Instant::now();
        s2.graceful_disconnect().await;
        let elapsed = started2.elapsed();
        assert!(elapsed >= Duration::from_millis(750), "must give writer time to flush, got {elapsed:?}");
        assert!(elapsed < Duration::from_millis(1600), "must be bounded around 800ms, got {elapsed:?}");

        // 3. Closed control channel: returns immediately.
        let (s3, out_rx3, _dead_tx3) = test_session();
        drop(out_rx3);
        let started3 = tokio::time::Instant::now();
        s3.graceful_disconnect().await;
        assert!(started3.elapsed() < Duration::from_millis(100));
    }
}
