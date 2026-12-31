//! vivo 通话接力 (telephone_handoff) 通话会话运行时（不含音频编解码，编解码在 Swift
//! AudioToolbox / AVFoundation 侧）。
//!
//! 职责边界（依据 Phase-1 静态反汇编 + 真机 0.2.1.3 探针实测）：
//! - 挂在共享 10380 `ControlHandle` 广播上，不另开控制连接：监听 `TELECOM_INFO:`
//!   与 `forward_telecom_message:`（官方 `processPhoneForwardMsg` 同源旁路）。
//! - 10381 是短生命周期端口：空闲/通话结束后拒连，仅在通话窗口内按需连接
//!   `/telephone_handoff/control`；`Connection refused` 只在通话窗口内有限退避重试，
//!   通话收尾（`id:14` 且 `callState` 为 7 或 10）后不再自动重连。
//! - WSS 握手只用子协议 `v1.hc.vivo.com.cn,<token>`（`upgrade_subprotocol_only`），
//!   与官方 `PhoneWebSocket` 一致。
//! - 心跳：`id:6, text:ping_<sec>` 约每 4s 发送；收到任何包含 `"ping"` 子串的文本帧
//!   只刷新活性、不进入业务分发（复刻官方 `ControlSocket::recv` 拦截规则）。
//! - PC→手机指令固定 `action:7`：`id:2` 接听、`id:1` 响铃挂断/拒接、`id:3` 通话中挂断、
//!   `id:4` 闭麦（`text` `"true"`/`"false"`，对应本地停发上行音频）。
//! - 音频流（`start_audio` 启动 `/output` + `/input` 两条 WSS）：
//!   官方触发为 `id:13`（切到电脑）与 `id:14` 非 `4/7/10` 状态，外加初始非 2 `callState`；
//!   收到 `id:19`（切回手机）或结束态时停止。
//! - 隐私：事件 JSON 与 tracing 日志只含数值状态码、布尔状态与计数，绝不输出号码、
//!   联系人姓名或位置文本。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{broadcast::error::RecvError, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use pcsuite_net::tls;
use pcsuite_net::ws::{WsClient, WsFrame};

use crate::callprobe::{build_handoff_cmd, HANDOFF_PREFIX};
use crate::config;
use crate::session::ControlHandle;
use crate::wsconn::Tls;

pub const CONTROL_PATH: &str = "/telephone_handoff/control";
pub const INPUT_PATH: &str = "/telephone_handoff/input";
pub const OUTPUT_PATH: &str = "/telephone_handoff/output";

/// `callState == 7` / `10` 在官方 `event_phone_call_state` 中走结束清理分支（真机亦核实）。
pub fn is_end_call_state(cs: i64) -> bool {
    cs == 7 || cs == 10
}

/// 官方挂断 `wire_id = 2*in_call_timing + 1`：未接通 `id:1`，通话计时中 `id:3`。
pub fn hangup_wire_id(in_call_timing: bool) -> i64 {
    if in_call_timing { 3 } else { 1 }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Strip control chars/newlines and bound length so error strings are single-line.
fn safe_err(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect()
}

async fn connect_wss(
    data_ip: &str,
    port: u16,
    path: &str,
    token: &str,
) -> Result<WsClient<Tls>, String> {
    let stream = timeout(Duration::from_secs(5), tls::connect_tls(data_ip, port))
        .await
        .map_err(|_| format!("tcp/tls connect :{port} timed out"))?
        .map_err(|e| format!("tcp/tls connect :{port} failed: {}", safe_err(&format!("{e:#}"))))?;
    let subproto = format!("{},{}", config::SUBPROTOCOL_BASE, token);
    let host = format!("{data_ip}:{port}");
    let mut ws: WsClient<Tls> = WsClient::new(stream);
    let status = timeout(
        Duration::from_secs(5),
        ws.upgrade_subprotocol_only(&host, path, &subproto),
    )
    .await
    .map_err(|_| format!("upgrade {path} timed out"))?
    .map_err(|e| format!("upgrade {path} io error: {}", safe_err(&e.to_string())))?;
    if !status.contains(" 101") {
        return Err(format!("upgrade {path} non-101: {}", safe_err(&status)));
    }
    Ok(ws)
}

/// Incremental ADTS frame splitter (mirrors official `AudioRecver::Consume` byte scan:
/// sync `0xFF` + second byte `>= 0xF0` with standard 13-bit `frame_length`).
#[derive(Default)]
pub struct AdtsFramer {
    buf: Vec<u8>,
}

impl AdtsFramer {
    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(data);
        if self.buf.len() > 128 * 1024 {
            let drop_n = self.buf.len() - 128 * 1024;
            self.buf.drain(..drop_n);
        }
        let mut out = Vec::new();
        loop {
            let pos = self
                .buf
                .windows(2)
                .position(|w| w[0] == 0xFF && (w[1] & 0xF6) == 0xF0);
            let Some(pos) = pos else {
                let keep_last = self.buf.last() == Some(&0xFF);
                self.buf.clear();
                if keep_last {
                    self.buf.push(0xFF);
                }
                break;
            };
            if pos > 0 {
                self.buf.drain(..pos);
            }
            if self.buf.len() < 7 {
                break;
            }
            let len = (((self.buf[3] & 3) as usize) << 11)
                | ((self.buf[4] as usize) << 3)
                | ((self.buf[5] as usize) >> 5);
            if len < 8 || len > 16 * 1024 {
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < len {
                break;
            }
            out.push(self.buf.drain(..len).collect());
        }
        out
    }
}

/// Parse numeric `callState` + `isMuted` out of `TELECOM_INFO:`. Returns `(callState, isMuted)`.
pub fn parse_telecom_info(text: &str) -> Option<(Option<i64>, Option<bool>)> {
    if !text.starts_with("TELECOM_INFO:") {
        return None;
    }
    let start = text.find('{')?;
    let v: Value = serde_json::from_str(&text[start..]).ok()?;
    let cs = v.get("callState").and_then(|x| {
        x.as_i64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    });
    let muted = v.get("isMuted").and_then(|b| b.as_bool());
    Some((cs, muted))
}

/// Extract `(id, text)` from a handoff event JSON (WSS frame body after optional
/// `TELECOM_HANDOFF_EVENT:` prefix, or 10380 `forward_telecom_message:` body).
pub fn parse_call_event(text: &str) -> Option<(i64, String)> {
    let body = text.strip_prefix(HANDOFF_PREFIX).unwrap_or(text);
    let start = body.find('{')?;
    let mut stream = serde_json::Deserializer::from_str(&body[start..]).into_iter::<Value>();
    let v = stream.next()?.ok()?;
    let obj = v.as_object()?;
    let id = obj.get("id").and_then(|x| {
        x.as_i64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })?;
    let t = obj
        .get("text")
        .and_then(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .or_else(|| x.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default();
    Some((id, t))
}

pub fn parse_forward_telecom(text: &str) -> Option<(i64, String)> {
    if !text.starts_with("forward_telecom_message:") {
        return None;
    }
    parse_call_event(text)
}

enum CoreCmd {
    Answer,
    Hangup,
    SetMuted(bool),
    StartAudio,
    StopAudio,
    Shutdown,
}

enum WsOut {
    Text(String),
    Pong(Vec<u8>),
}

struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum InternalMsg {
    CtrlReady { gen: u64, out_tx: mpsc::UnboundedSender<WsOut> },
    CtrlConnectFailed { gen: u64, err: String },
    CtrlClosed { gen: u64 },
    PhoneEvent { id: i64, text: String },
    AudioStarted { gen: u64, out_ok: bool, in_ok: bool },
    AudioStopped { gen: u64 },
}

struct RelayShared {
    cmd_tx: mpsc::UnboundedSender<CoreCmd>,
    stop_tx: watch::Sender<bool>,
    mic_slot: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    audio_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    root: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for RelayShared {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(h) = self.root.lock().unwrap().take() {
            h.abort();
        }
    }
}

/// Handle given to FFI. Cloneable; all operations are non-blocking.
#[derive(Clone)]
pub struct CallRelayHandle {
    inner: Arc<RelayShared>,
}

impl CallRelayHandle {
    pub fn command(&self, cmd: &str) {
        let c = match cmd {
            "answer" => Some(CoreCmd::Answer),
            "hangup" => Some(CoreCmd::Hangup),
            "mute_on" => Some(CoreCmd::SetMuted(true)),
            "mute_off" => Some(CoreCmd::SetMuted(false)),
            "audio_on" => Some(CoreCmd::StartAudio),
            "audio_off" => Some(CoreCmd::StopAudio),
            _ => None,
        };
        if let Some(c) = c {
            let _ = self.inner.cmd_tx.send(c);
        }
    }

    /// Push one ADTS-framed AAC frame (base64 from Swift). Non-blocking: drops the
    /// frame if the bounded uplink queue (32 frames ≈ 0.7s) is full or mic is idle.
    pub fn push_mic_b64(&self, b64: &str) {
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return;
        };
        if bytes.is_empty() || bytes.len() > 16_384 {
            return;
        }
        if let Ok(slot) = self.inner.mic_slot.lock() {
            if let Some(tx) = slot.as_ref() {
                let _ = tx.try_send(bytes);
            }
        }
    }

    /// Wait up to `dur` for one ADTS downlink frame; `None` on timeout or channel close.
    pub async fn next_audio(&self, dur: Duration) -> Option<Vec<u8>> {
        let mut rx = self.inner.audio_rx.lock().await;
        timeout(dur, rx.recv()).await.ok().flatten()
    }

    pub fn stop(&self) {
        let _ = self.inner.cmd_tx.send(CoreCmd::Shutdown);
        let _ = self.inner.stop_tx.send(true);
    }
}

/// Spawn the relay runtime on the crate's shared tokio runtime (caller runs inside runtime).
/// Returns `(handle, event_rx)` — `event_rx` yields JSON state snapshots for the UI.
pub fn spawn_call_relay(
    control: ControlHandle,
    data_ip: String,
    token: String,
    port: u16,
) -> (CallRelayHandle, mpsc::UnboundedReceiver<String>) {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<CoreCmd>();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel::<String>();
    let (int_tx, int_rx) = mpsc::unbounded_channel::<InternalMsg>();
    let (audio_tx, audio_rx) = mpsc::channel::<Vec<u8>>(128);
    let (stop_tx, stop_rx) = watch::channel(false);
    let mic_slot: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let rx_frames = Arc::new(AtomicU64::new(0));
    let mic_frames = Arc::new(AtomicU64::new(0));

    let bcast_rx = control.subscribe();
    let shared = Arc::new(RelayShared {
        cmd_tx,
        stop_tx,
        mic_slot: mic_slot.clone(),
        audio_rx: Arc::new(tokio::sync::Mutex::new(audio_rx)),
        root: Mutex::new(None),
    });

    let sup = Supervisor {
        data_ip,
        token,
        port,
        evt_tx,
        int_tx,
        audio_tx,
        mic_slot: mic_slot.clone(),
        rx_frames: rx_frames.clone(),
        mic_frames: mic_frames.clone(),
        phase: "idle",
        call_state: -1,
        in_call_timing: false,
        muted: false,
        audio_active: false,
        control_ready: false,
        want_control: false,
        ctrl_connecting: false,
        ctrl_gen: 0,
        ctrl_out: None,
        ctrl_guard: None,
        next_ctrl_retry: None,
        pending: VecDeque::new(),
        audio_gen: 0,
        audio_guard: None,
        ended_at: None,
        hangup_at: None,
        last_emitted: String::new(),
    };

    let root_handle = tokio::spawn(run_supervisor(
        sup,
        control,
        bcast_rx,
        cmd_rx,
        int_rx,
        stop_rx,
    ));
    *shared.root.lock().unwrap() = Some(root_handle);
    (CallRelayHandle { inner: shared }, evt_rx)
}

struct Supervisor {
    data_ip: String,
    token: String,
    port: u16,
    evt_tx: mpsc::UnboundedSender<String>,
    int_tx: mpsc::UnboundedSender<InternalMsg>,
    audio_tx: mpsc::Sender<Vec<u8>>,
    mic_slot: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    rx_frames: Arc<AtomicU64>,
    mic_frames: Arc<AtomicU64>,
    phase: &'static str,
    call_state: i64,
    in_call_timing: bool,
    muted: bool,
    audio_active: bool,
    control_ready: bool,
    want_control: bool,
    ctrl_connecting: bool,
    ctrl_gen: u64,
    ctrl_out: Option<mpsc::UnboundedSender<WsOut>>,
    ctrl_guard: Option<AbortOnDrop>,
    next_ctrl_retry: Option<Instant>,
    pending: VecDeque<(String, Instant)>,
    audio_gen: u64,
    audio_guard: Option<AbortOnDrop>,
    ended_at: Option<Instant>,
    hangup_at: Option<Instant>,
    last_emitted: String,
}

impl Supervisor {
    fn emit_state(&mut self) {
        let s = json!({
            "type": "state",
            "phase": self.phase,
            "callState": self.call_state,
            "controlReady": self.control_ready,
            "wssConnecting": self.ctrl_connecting,
            "audioActive": self.audio_active,
            "muted": self.muted,
            "rxFrames": self.rx_frames.load(Ordering::Relaxed),
            "micFrames": self.mic_frames.load(Ordering::Relaxed),
        })
        .to_string();
        if s != self.last_emitted {
            self.last_emitted = s.clone();
            let _ = self.evt_tx.send(s);
        }
    }

    fn send_or_queue_wire(&mut self, wire: String) {
        if let Some(out) = &self.ctrl_out {
            if out.send(WsOut::Text(wire.clone())).is_ok() {
                return;
            }
        }
        if self.pending.len() < 8 {
            self.pending.push_back((wire, Instant::now()));
        }
        self.want_control = true;
        self.ensure_control();
    }

    fn ensure_control(&mut self) {
        if self.ctrl_out.is_some() || self.ctrl_connecting {
            return;
        }
        self.ctrl_gen += 1;
        let gen = self.ctrl_gen;
        self.ctrl_connecting = true;
        self.ctrl_guard = None;
        let h = tokio::spawn(run_control_conn_task(
            gen,
            self.data_ip.clone(),
            self.token.clone(),
            self.port,
            self.int_tx.clone(),
        ));
        self.ctrl_guard = Some(AbortOnDrop(h));
        tracing::info!(gen, port = self.port, "[callrelay] opening control wss");
    }

    fn close_control(&mut self) {
        self.ctrl_out = None;
        self.ctrl_connecting = false;
        self.control_ready = false;
        self.ctrl_guard = None; // Drop aborts task (and its nested writer guard)
    }

    fn start_audio(&mut self) {
        if self.audio_guard.is_some() {
            return; // already starting or active
        }
        self.audio_gen += 1;
        let gen = self.audio_gen;
        let (mic_tx, mic_rx) = mpsc::channel::<Vec<u8>>(32);
        if let Ok(mut slot) = self.mic_slot.lock() {
            *slot = Some(mic_tx);
        }
        let h = tokio::spawn(run_audio_pair(
            gen,
            self.data_ip.clone(),
            self.token.clone(),
            self.port,
            self.int_tx.clone(),
            mic_rx,
            self.audio_tx.clone(),
            self.rx_frames.clone(),
            self.mic_frames.clone(),
        ));
        self.audio_guard = Some(AbortOnDrop(h));
        tracing::info!(gen, port = self.port, "[callrelay] opening audio streams");
    }

    fn stop_audio(&mut self) {
        if let Ok(mut slot) = self.mic_slot.lock() {
            *slot = None;
        }
        self.audio_guard = None; // Drop aborts pair task → closes /input and /output sockets
        self.audio_active = false;
    }

    fn enter_ended(&mut self) {
        self.stop_audio();
        self.in_call_timing = false;
        self.phase = "ended";
        self.ended_at = Some(Instant::now());
        self.want_control = false;
        self.pending.clear();
        self.hangup_at = None;
    }

    fn handle_call_event(&mut self, id: i64, text: &str) {
        match id {
            1 => {
                if text == "true" {
                    self.muted = true;
                } else if text == "false" {
                    self.muted = false;
                }
            }
            3 => {
                // Other terminal answered
                self.stop_audio();
                self.close_control();
                self.phase = "idle";
                self.in_call_timing = false;
                self.want_control = false;
            }
            12 => {
                self.in_call_timing = true;
                if self.phase != "idle" {
                    self.phase = "active";
                }
            }
            13 => {
                self.in_call_timing = true;
                self.phase = "active";
                self.start_audio();
            }
            14 => {
                if let Ok(cs) = text.trim().parse::<i64>() {
                    self.call_state = cs;
                    if is_end_call_state(cs) {
                        self.enter_ended();
                    } else if cs == 2 {
                        if !self.in_call_timing && self.phase != "active" {
                            self.phase = "ringing";
                        }
                    } else if cs == 4 {
                        if self.in_call_timing {
                            self.phase = "active";
                        }
                    } else {
                        // Official event_phone_call_state: non-4/7/10 text calls startStream().
                        self.in_call_timing = true;
                        self.phase = "active";
                        self.start_audio();
                    }
                }
            }
            19 => {
                self.stop_audio();
            }
            21 => {
                self.stop_audio();
                self.close_control();
                self.phase = "idle";
                self.in_call_timing = false;
                self.want_control = false;
            }
            _ => {} // AI sync (20), multi-number mark (28), ping ack (26) etc. ignored
        }
        self.emit_state();
    }

    fn on_control_text(&mut self, text: &str) {
        if let Some((cs, is_muted)) = parse_telecom_info(text) {
            if let Some(m) = is_muted {
                self.muted = m;
            }
            if let Some(cs) = cs {
                self.call_state = cs;
                match self.phase {
                    "idle" if cs == 2 => {
                        self.phase = "ringing";
                        self.in_call_timing = false;
                        self.want_control = true;
                        self.ensure_control();
                    }
                    "idle" if !is_end_call_state(cs) => {
                        self.phase = "active";
                        self.in_call_timing = true;
                        self.want_control = true;
                        self.ensure_control();
                        self.start_audio();
                    }
                    "ringing" if cs != 2 && !is_end_call_state(cs) => {
                        self.phase = "active";
                        self.in_call_timing = true;
                        self.start_audio();
                    }
                    "ringing" | "active" if is_end_call_state(cs) => {
                        self.enter_ended();
                    }
                    _ => {}
                }
            }
            self.emit_state();
        } else if let Some((id, t)) = parse_forward_telecom(text) {
            self.handle_call_event(id, &t);
        }
    }

    fn on_internal(&mut self, msg: InternalMsg) {
        match msg {
            InternalMsg::CtrlReady { gen, out_tx } => {
                if gen != self.ctrl_gen {
                    return;
                }
                self.ctrl_connecting = false;
                self.control_ready = true;
                self.ctrl_out = Some(out_tx.clone());
                while let Some((cmd, ts)) = self.pending.pop_front() {
                    if ts.elapsed() <= Duration::from_secs(6) {
                        let _ = out_tx.send(WsOut::Text(cmd));
                    }
                }
            }
            InternalMsg::CtrlConnectFailed { gen, err } => {
                if gen != self.ctrl_gen {
                    return;
                }
                self.ctrl_connecting = false;
                self.control_ready = false;
                self.ctrl_guard = None;
                tracing::info!(err = %err, "[callrelay] control wss connect failed");
                if self.want_control && matches!(self.phase, "ringing" | "active") {
                    self.next_ctrl_retry = Some(Instant::now() + Duration::from_secs(2));
                }
            }
            InternalMsg::CtrlClosed { gen } => {
                if gen != self.ctrl_gen {
                    return;
                }
                self.close_control();
                if self.want_control && matches!(self.phase, "ringing" | "active") {
                    self.next_ctrl_retry = Some(Instant::now() + Duration::from_secs(2));
                }
            }
            InternalMsg::PhoneEvent { id, text } => {
                self.handle_call_event(id, &text);
            }
            InternalMsg::AudioStarted { gen, out_ok, in_ok } => {
                if gen != self.audio_gen {
                    return;
                }
                self.audio_active = out_ok || in_ok;
                tracing::info!(gen, out_ok, in_ok, "[callrelay] audio streams started");
            }
            InternalMsg::AudioStopped { gen } => {
                if gen != self.audio_gen {
                    return;
                }
                if let Ok(mut slot) = self.mic_slot.lock() {
                    *slot = None;
                }
                self.audio_guard = None;
                self.audio_active = false;
            }
        }
        self.emit_state();
    }

    fn on_tick(&mut self) {
        self.pending.retain(|(_, ts)| ts.elapsed() <= Duration::from_secs(6));
        if self.ctrl_out.is_none() && !self.ctrl_connecting {
            if let Some(at) = self.next_ctrl_retry {
                if Instant::now() >= at
                    && self.want_control
                    && matches!(self.phase, "ringing" | "active")
                {
                    self.next_ctrl_retry = None;
                    self.ensure_control();
                }
            }
        }
        if self.phase == "ended" {
            if let Some(t0) = self.ended_at {
                let secs = t0.elapsed().as_secs();
                if secs >= 3 && self.ctrl_out.is_some() {
                    self.close_control();
                }
                if secs >= 6 {
                    self.phase = "idle";
                    self.ended_at = None;
                }
            }
        }
        if let Some(t0) = self.hangup_at {
            if t0.elapsed() >= Duration::from_secs(8) && !matches!(self.phase, "idle" | "ended") {
                self.enter_ended();
            }
        }
        if self.audio_active {
            self.emit_state();
        }
    }

    fn on_cmd(&mut self, cmd: CoreCmd) -> bool {
        match cmd {
            CoreCmd::Answer => {
                self.in_call_timing = true;
                if self.phase == "ringing" {
                    self.phase = "active";
                }
                self.send_or_queue_wire(build_handoff_cmd(2, ""));
            }
            CoreCmd::Hangup => {
                let id = hangup_wire_id(self.in_call_timing);
                self.send_or_queue_wire(build_handoff_cmd(id, ""));
                self.hangup_at = Some(Instant::now());
            }
            CoreCmd::SetMuted(b) => {
                self.muted = b;
                let wire = build_handoff_cmd(4, if b { "true" } else { "false" });
                if let Some(out) = &self.ctrl_out {
                    let _ = out.send(WsOut::Text(wire));
                }
            }
            CoreCmd::StartAudio => {
                self.start_audio();
                self.emit_state();
            }
            CoreCmd::StopAudio => {
                self.stop_audio();
                self.emit_state();
            }
            CoreCmd::Shutdown => return false,
        }
        true
    }
}

async fn run_supervisor(
    mut sup: Supervisor,
    control: ControlHandle,
    mut bcast_rx: tokio::sync::broadcast::Receiver<String>,
    mut cmd_rx: mpsc::UnboundedReceiver<CoreCmd>,
    mut int_rx: mpsc::UnboundedReceiver<InternalMsg>,
    mut stop_rx: watch::Receiver<bool>,
) {
    // Ensure phone subscribes phoneCall relay family even if verify/notify toggles are off.
    let _ = control.send(pcsuite_proto::verify::pc_config()).await;
    sup.emit_state();
    let mut tick = tokio::time::interval(Duration::from_millis(1000));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            c = cmd_rx.recv() => match c {
                Some(c) => {
                    if sup.on_cmd(c) { sup.emit_state(); } else { break; }
                }
                None => break,
            },
            r = bcast_rx.recv() => match r {
                Ok(text) => sup.on_control_text(&text),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            },
            m = int_rx.recv() => {
                if let Some(m) = m {
                    sup.on_internal(m);
                } else {
                    break;
                }
            }
            _ = tick.tick() => sup.on_tick(),
        }
    }
    sup.stop_audio();
    sup.close_control();
    tracing::info!("[callrelay] supervisor exited, all streams closed");
}

async fn run_control_conn_task(
    gen: u64,
    data_ip: String,
    token: String,
    port: u16,
    int_tx: mpsc::UnboundedSender<InternalMsg>,
) {
    let ws = match connect_wss(&data_ip, port, CONTROL_PATH, &token).await {
        Ok(ws) => ws,
        Err(err) => {
            let _ = int_tx.send(InternalMsg::CtrlConnectFailed { gen, err });
            return;
        }
    };
    let (mut rd, mut wr): (
        WsClient<ReadHalf<Tls>>,
        WsClient<WriteHalf<Tls>>,
    ) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsOut>();

    let writer = tokio::spawn(async move {
        // Official immediate heartbeat on connect, then roughly every 4s.
        if wr
            .send_text(&build_handoff_cmd(6, &format!("ping_{}", now_unix_secs())))
            .await
            .is_err()
        {
            return;
        }
        let mut ping_iv = tokio::time::interval(Duration::from_secs(4));
        ping_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ping_iv.tick().await; // consume immediate first tick
        loop {
            tokio::select! {
                m = out_rx.recv() => match m {
                    Some(WsOut::Text(s)) => if wr.send_text(&s).await.is_err() { break; },
                    Some(WsOut::Pong(p)) => if wr.send_pong(&p).await.is_err() { break; },
                    None => break,
                },
                _ = ping_iv.tick() => {
                    let ping = build_handoff_cmd(6, &format!("ping_{}", now_unix_secs()));
                    if wr.send_text(&ping).await.is_err() { break; }
                }
            }
        }
    });
    let writer_guard = AbortOnDrop(writer);

    let _ = int_tx.send(InternalMsg::CtrlReady { gen, out_tx: out_tx.clone() });
    loop {
        match rd.recv().await {
            Ok(WsFrame::Text(t)) => {
                // Official ControlSocket::recv rule: any frame containing "ping"
                // refreshes liveness and is NOT dispatched as an event.
                if t.contains("ping") {
                    continue;
                }
                if let Some((id, text)) = parse_call_event(&t) {
                    if int_tx.send(InternalMsg::PhoneEvent { id, text }).is_err() {
                        break;
                    }
                }
            }
            Ok(WsFrame::Ping(p)) => {
                let _ = out_tx.send(WsOut::Pong(p));
            }
            Ok(WsFrame::Pong(_)) | Ok(WsFrame::Binary(_)) => {}
            Ok(WsFrame::Close) | Err(_) => break,
        }
    }
    drop(out_tx);
    drop(writer_guard);
    let _ = int_tx.send(InternalMsg::CtrlClosed { gen });
}

#[allow(clippy::too_many_arguments)]
async fn run_audio_pair(
    gen: u64,
    data_ip: String,
    token: String,
    port: u16,
    int_tx: mpsc::UnboundedSender<InternalMsg>,
    mut mic_rx: mpsc::Receiver<Vec<u8>>,
    audio_tx: mpsc::Sender<Vec<u8>>,
    rx_frames: Arc<AtomicU64>,
    mic_frames: Arc<AtomicU64>,
) {
    let mut out_ws: Option<WsClient<Tls>> = None;
    let mut in_ws: Option<WsClient<Tls>> = None;
    for attempt in 0..4u32 {
        if out_ws.is_some() && in_ws.is_some() {
            break;
        }
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if out_ws.is_none() {
            if let Ok(w) = connect_wss(&data_ip, port, OUTPUT_PATH, &token).await {
                out_ws = Some(w);
            }
        }
        if in_ws.is_none() {
            if let Ok(w) = connect_wss(&data_ip, port, INPUT_PATH, &token).await {
                in_ws = Some(w);
            }
        }
    }
    let out_ok = out_ws.is_some();
    let in_ok = in_ws.is_some();
    if !out_ok && !in_ok {
        let _ = int_tx.send(InternalMsg::AudioStopped { gen });
        return;
    }
    let _ = int_tx.send(InternalMsg::AudioStarted { gen, out_ok, in_ok });

    let mut out_split = out_ws.map(|w| w.split());
    let mut in_split = in_ws.map(|w| w.split());
    let mut out_alive = out_ok;
    let mut in_alive = in_ok;
    let mut mic_open = true;
    let mut framer = AdtsFramer::default();

    loop {
        if !out_alive && !in_alive {
            break;
        }
        tokio::select! {
            m = mic_rx.recv(), if mic_open => match m {
                Some(frame) => {
                    if in_alive {
                        if let Some((_, wr)) = in_split.as_mut() {
                            if wr.send_binary(&frame).await.is_ok() {
                                mic_frames.fetch_add(1, Ordering::Relaxed);
                            } else {
                                in_alive = false;
                            }
                        }
                    }
                }
                None => mic_open = false,
            },
            r = async { out_split.as_mut().unwrap().0.recv().await }, if out_alive => match r {
                Ok(WsFrame::Binary(b)) => {
                    for frame in framer.push(&b) {
                        if audio_tx.try_send(frame).is_ok() {
                            rx_frames.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(WsFrame::Ping(p)) => {
                    if let Some((_, wr)) = out_split.as_mut() {
                        let _ = wr.send_pong(&p).await;
                    }
                }
                Ok(WsFrame::Text(_) | WsFrame::Pong(_)) => {}
                Ok(WsFrame::Close) | Err(_) => out_alive = false,
            },
            r = async { in_split.as_mut().unwrap().0.recv().await }, if in_alive => match r {
                Ok(WsFrame::Ping(p)) => {
                    if let Some((_, wr)) = in_split.as_mut() {
                        let _ = wr.send_pong(&p).await;
                    }
                }
                Ok(WsFrame::Close) | Err(_) => in_alive = false,
                _ => {}
            },
        }
    }
    let _ = int_tx.send(InternalMsg::AudioStopped { gen });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adts_frame(payload_len: usize) -> Vec<u8> {
        let total = payload_len + 7;
        let mut v = vec![
            0xFF,
            0xF1,
            0x50,
            0x80 | (((total >> 11) & 3) as u8),
            ((total >> 3) & 0xFF) as u8,
            (((total & 7) << 5) | 0x1F) as u8,
            0xFC,
        ];
        v.extend((0..payload_len).map(|i| (i % 251) as u8));
        v
    }

    #[test]
    fn adts_framer_handles_concatenation_and_splits() {
        let a = adts_frame(200);
        let b = adts_frame(130);
        let mut f = AdtsFramer::default();
        // Two concatenated frames plus leading junk
        let mut combined = vec![0x00, 0x12, 0xFF, 0x99];
        combined.extend_from_slice(&a);
        combined.extend_from_slice(&b);
        let got = f.push(&combined);
        assert_eq!(got, vec![a.clone(), b.clone()]);

        // Frame split mid-header across two WS messages, plus trailing 0xFF
        let c = adts_frame(64);
        assert!(f.push(&c[..3]).is_empty());
        assert_eq!(f.push(&c[3..]), vec![c]);
    }

    #[test]
    fn adts_framer_resyncs_on_corrupt_length() {
        let mut f = AdtsFramer::default();
        // Corrupt header claiming length 0x0000 (< 8) followed by valid frame
        let bad = [0xFF, 0xF1, 0x50, 0x80, 0x00, 0x1F, 0xFC, 0xFF];
        let good = adts_frame(32);
        let mut buf = bad.to_vec();
        buf.extend_from_slice(&good);
        assert_eq!(f.push(&buf), vec![good]);
    }

    #[test]
    fn parses_telecom_info_and_forward_events() {
        let (cs, m) = parse_telecom_info(
            r#"TELECOM_INFO:{"callState":2,"isMuted":false,"number":"13100000000"}"#,
        )
        .unwrap();
        assert_eq!(cs, Some(2));
        assert_eq!(m, Some(false));

        let (id, t) = parse_forward_telecom(
            r#"forward_telecom_message:{"action":8,"id":14,"text":"7","sessionId":"xyz"}"#,
        )
        .unwrap();
        assert_eq!(id, 14);
        assert_eq!(t, "7");

        let wss = format!(r#"{HANDOFF_PREFIX}{{"action":8,"id":14,"text":"10"}}"#);
        assert_eq!(parse_call_event(&wss), Some((14, "10".into())));

        assert!(parse_forward_telecom("TELECOM_INFO:{}").is_none());
    }

    #[test]
    fn wire_command_rules_match_official() {
        assert_eq!(hangup_wire_id(false), 1);
        assert_eq!(hangup_wire_id(true), 3);
        assert!(is_end_call_state(7) && is_end_call_state(10) && !is_end_call_state(4));
        assert_eq!(
            build_handoff_cmd(4, "true"),
            format!(r#"{HANDOFF_PREFIX}{{"action":7,"id":4,"text":"true"}}"#)
        );
    }
}
