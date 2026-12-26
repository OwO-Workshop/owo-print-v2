// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `owod` v2 `stream.open` `SCM_RIGHTS` SHM camera handoff, `OWOR` RGBA8
//! seqlock verification, `stream.close` / disconnect teardown, and mock TLS RTSPS (`:322`)
//! keep-alive, stall timeout, and `TEARDOWN`.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use owo_printd::bambu::camera::{
    DEFAULT_RTSP_KEEPALIVE_SECS, FFMPEG_STDERR_TAIL_MAX_BYTES, StderrTailBuffer,
    format_rtsp_session_request, keepalive_interval, parse_rtsp_session_header,
};
use owo_printd::core::{CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError};
use owo_printd::daemon::{
    CameraStreamProvider, MAX_CAMERA_SHM_STREAMS, read_json_frame, run_daemon_session_with_camera,
    write_json_frame,
};
use owo_printd::models::ModelLibrary;
use owo_printd::service::PrintService;
use owo_printd::shm_camera::{
    OWOR_FORMAT_RGBA8, OWOR_HEADER_BYTES, OWOR_MAGIC, OWOR_VERSION, SHM_HEADER_BYTES,
    ShmCameraWriter, decode_owor_rgba8_frame,
};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

use owo_ctl::stream::send_stream_fd;

struct SyntheticRgbaCameraProvider {
    width: u32,
    height: u32,
    starts: Arc<AtomicUsize>,
    stream_dropped: Arc<AtomicBool>,
    last_printer_id: Arc<Mutex<Option<String>>>,
}

impl SyntheticRgbaCameraProvider {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            starts: Arc::new(AtomicUsize::new(0)),
            stream_dropped: Arc::new(AtomicBool::new(false)),
            last_printer_id: Arc::new(Mutex::new(None)),
        }
    }
}

#[async_trait]
impl CameraStreamProvider for SyntheticRgbaCameraProvider {
    async fn start_camera_stream(
        &self,
        printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.last_printer_id.lock() {
            *guard = printer_id.map(str::to_owned);
        }
        let (tx, rx) = mpsc::channel(4);
        let width = self.width;
        let height = self.height;
        let dropped = Arc::clone(&self.stream_dropped);
        tokio::spawn(async move {
            let byte_len = (width as usize) * (height as usize) * 4;
            for idx in 1u64..=1_000 {
                let fill = (idx % 250) as u8 + 1;
                let mut rgba = vec![fill; byte_len];
                rgba[0] = 0xDE;
                rgba[1] = 0xAD;
                rgba[2] = fill;
                rgba[3] = 0xFF;
                let frame = CameraFrame {
                    format: CameraFrameFormat::Rgba,
                    bytes: rgba,
                    timestamp_ms: 10_000 + idx,
                    width: Some(width),
                    height: Some(height),
                };
                if tx.send(Ok(frame)).await.is_err() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
            dropped.store(true, Ordering::Release);
        });
        Ok(rx)
    }
}

async fn perform_mock_owod_handshake(hub: &mut UnixStream) -> TestResult {
    let hello = timeout(Duration::from_secs(2), read_json_frame(hub))
        .await??
        .ok_or("missing hello frame")?;
    assert_eq!(hello["method"], json!("hello"));
    assert_eq!(hello["params"]["features"], json!(["scm_rights"]));
    let hello_id = hello["id"].as_u64().ok_or("hello missing id")?;
    write_json_frame(
        hub,
        &json!({ "type": "res", "id": hello_id, "ok": true, "result": { "max_frame_bytes": 262144 } }),
    )
    .await?;

    let reg = timeout(Duration::from_secs(2), read_json_frame(hub))
        .await??
        .ok_or("missing service.register frame")?;
    assert_eq!(reg["method"], json!("service.register"));
    let reg_id = reg["id"].as_u64().ok_or("service.register missing id")?;
    write_json_frame(
        hub,
        &json!({ "type": "res", "id": reg_id, "ok": true, "result": {} }),
    )
    .await?;

    let state = timeout(Duration::from_secs(2), read_json_frame(hub))
        .await??
        .ok_or("missing initial state.publish frame")?;
    assert_eq!(state["method"], json!("state.publish"));
    Ok(())
}

async fn assert_ping_pong(hub: &mut UnixStream, ts_ms: u64) -> TestResult {
    write_json_frame(hub, &json!({ "type": "ping", "ts_ms": ts_ms })).await?;
    let pong = timeout(Duration::from_secs(2), read_json_frame(hub))
        .await??
        .ok_or("EOF waiting for pong")?;
    assert_eq!(pong["type"], json!("pong"));
    assert_eq!(pong["ts_ms"], json!(ts_ms));
    Ok(())
}

fn read_raw_owor_from_shm_file(shm_fd: i32, total_len: usize) -> TestResult<(u64, Vec<u8>)> {
    let mut raw = vec![0u8; total_len];
    // SAFETY: `pread` reads without mutating the file offset into valid `raw` storage.
    let n = unsafe {
        libc::pread(
            shm_fd,
            raw.as_mut_ptr().cast::<libc::c_void>(),
            total_len,
            0,
        )
    };
    if n < SHM_HEADER_BYTES as isize {
        return Err(format!("pread returned {n}").into());
    }
    let seq = u64::from_ne_bytes(
        raw[0..8]
            .try_into()
            .map_err(|_| "failed decoding seq bytes")?,
    );
    let payload_len = u32::from_ne_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| "failed decoding payload_len bytes")?,
    ) as usize;
    let end = SHM_HEADER_BYTES + payload_len;
    if end > raw.len() {
        return Err(format!("payload_len {payload_len} out of bounds").into());
    }
    Ok((seq, raw[SHM_HEADER_BYTES..end].to_vec()))
}

#[tokio::test]
async fn owod_stream_open_scm_rights_pumps_rgba8_owor_frames_and_cleans_up_on_stream_close()
-> TestResult {
    let dir = std::env::temp_dir().join(format!(
        "owo-printd-cam-shm-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let models = ModelLibrary::open(dir.join("models"))?;
    let svc = Arc::new(PrintService::new(models));

    let provider = Arc::new(SyntheticRgbaCameraProvider::new(64, 32));
    let (mut hub, daemon_sock) = UnixStream::pair()?;

    let daemon_task = tokio::spawn({
        let svc = Arc::clone(&svc);
        let provider: Arc<dyn CameraStreamProvider> = provider.clone();
        async move { run_daemon_session_with_camera(daemon_sock, svc, Some(provider)).await }
    });

    perform_mock_owod_handshake(&mut hub).await?;

    // Allocate an unlinked 0600 SHM region (matching owod's ShmRegion::create_unlinked).
    let payload_cap = OWOR_HEADER_BYTES + 64 * 32 * 4 + 1024;
    let hub_shm = ShmCameraWriter::create_in(&dir.join("shm"), payload_cap)?;

    let stream_id: u32 = 7;
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "ts_ms": 1_700_000_000_000u64,
            "params": {
                "stream_id": stream_id,
                "purpose": "print_camera",
                "fd_kind": "shm",
            }
        }),
    )
    .await?;
    send_stream_fd(hub.as_raw_fd(), &stream_id.to_be_bytes(), hub_shm.fd())?;

    // Wait for frames to be written by the daemon's camera pump into the shared mapping.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut observed_seq = 0u64;
    while tokio::time::Instant::now() < deadline {
        observed_seq = hub_shm.seq();
        if observed_seq >= 4 && (observed_seq & 1) == 0 {
            break;
        }
        sleep(Duration::from_millis(15)).await;
    }
    assert!(
        observed_seq >= 4 && (observed_seq & 1) == 0,
        "expected >= 2 committed frames (even seq >= 4), got seq={observed_seq}"
    );

    // Inspect raw OWOR bytes via reader side & verify header fields byte-for-byte.
    let frame = hub_shm
        .read_latest_frame()
        .ok_or("reader failed to decode OWOR frame from SHM")?;
    assert_eq!(frame.width, 64);
    assert_eq!(frame.height, 32);
    assert_eq!(frame.rgba.len(), 64 * 32 * 4);
    assert_eq!(frame.rgba[0], 0xDE);
    assert_eq!(frame.rgba[1], 0xAD);
    assert_eq!(frame.rgba[3], 0xFF);
    assert!(frame.timestamp_ms >= 10_001);

    let (_raw_seq, raw_payload) =
        read_raw_owor_from_shm_file(hub_shm.fd().as_raw_fd(), SHM_HEADER_BYTES + payload_cap)?;
    assert_eq!(&raw_payload[0..4], OWOR_MAGIC);
    assert_eq!(
        u32::from_le_bytes(raw_payload[4..8].try_into()?),
        OWOR_VERSION
    );
    assert_eq!(u32::from_le_bytes(raw_payload[8..12].try_into()?), 64);
    assert_eq!(u32::from_le_bytes(raw_payload[12..16].try_into()?), 32);
    assert_eq!(
        u32::from_le_bytes(raw_payload[16..20].try_into()?),
        OWOR_FORMAT_RGBA8
    );
    assert!(decode_owor_rgba8_frame(&raw_payload).is_ok());

    // Send stream.close and verify the upstream camera pump stops promptly.
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.close",
            "params": { "stream_id": stream_id }
        }),
    )
    .await?;

    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < stop_deadline {
        if provider.stream_dropped.load(Ordering::Acquire) {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        provider.stream_dropped.load(Ordering::Acquire),
        "camera stream must drop cleanly on stream.close"
    );

    // Verify control-plane framing stays completely synchronized after SCM_RIGHTS + stream.close.
    assert_ping_pong(&mut hub, 4242).await?;

    drop(hub);
    timeout(Duration::from_secs(2), daemon_task).await???;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn owod_session_disconnect_cancels_active_camera_pump_and_routes_printer_id() -> TestResult {
    let dir = std::env::temp_dir().join(format!(
        "owo-printd-cam-disconnect-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let models = ModelLibrary::open(dir.join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let provider = Arc::new(SyntheticRgbaCameraProvider::new(16, 16));
    let (mut hub, daemon_sock) = UnixStream::pair()?;

    let daemon_task = tokio::spawn({
        let svc = Arc::clone(&svc);
        let provider: Arc<dyn CameraStreamProvider> = provider.clone();
        async move { run_daemon_session_with_camera(daemon_sock, svc, Some(provider)).await }
    });

    perform_mock_owod_handshake(&mut hub).await?;

    let hub_shm = ShmCameraWriter::create_in(&dir.join("shm"), 4096)?;
    let stream_id: u32 = 19;
    // Verify `transport: "shm"` + `StreamOpenNotify` `extra.device_id` routing.
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "params": {
                "stream_id": stream_id,
                "purpose": "print_camera",
                "transport": "shm",
                "device_id": "h2c-studio",
            }
        }),
    )
    .await?;
    send_stream_fd(hub.as_raw_fd(), &stream_id.to_be_bytes(), hub_shm.fd())?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && hub_shm.seq() < 2 {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(hub_shm.seq() >= 2, "expected at least one SHM frame");
    let captured_id = provider
        .last_printer_id
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    assert_eq!(captured_id.as_deref(), Some("h2c-studio"));

    // Disconnect owod without sending stream.close — daemon must cancel pump on disconnect.
    drop(hub);
    timeout(Duration::from_secs(2), daemon_task).await???;

    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < stop_deadline {
        if provider.stream_dropped.load(Ordering::Acquire) {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        provider.stream_dropped.load(Ordering::Acquire),
        "camera stream must drop cleanly on session disconnect"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn owod_stream_open_handles_mismatched_tag_non_shm_fd_and_fails_closed_on_zero_fds()
-> TestResult {
    let dir = std::env::temp_dir().join(format!(
        "owo-printd-cam-neg-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let models = ModelLibrary::open(dir.join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let provider = Arc::new(SyntheticRgbaCameraProvider::new(16, 16));
    let (mut hub, daemon_sock) = UnixStream::pair()?;

    let daemon_task = tokio::spawn({
        let svc = Arc::clone(&svc);
        let provider: Arc<dyn CameraStreamProvider> = provider.clone();
        async move { run_daemon_session_with_camera(daemon_sock, svc, Some(provider)).await }
    });

    perform_mock_owod_handshake(&mut hub).await?;

    // 1. Mismatched 4-byte BE stream_id tag: FD drained cleanly, pump NOT started, framing intact.
    let hub_shm = ShmCameraWriter::create_in(&dir.join("shm"), 4096)?;
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "params": { "stream_id": 11, "purpose": "print_camera", "fd_kind": "shm" }
        }),
    )
    .await?;
    send_stream_fd(hub.as_raw_fd(), &99u32.to_be_bytes(), hub_shm.fd())?;
    assert_ping_pong(&mut hub, 1001).await?;
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);

    // 2. Non-SHM fd_kind ("socket"): FD drained cleanly, pump NOT started, framing intact.
    let (s_a, _s_b) = std::os::unix::net::UnixStream::pair()?;
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "params": { "stream_id": 12, "purpose": "print_camera", "fd_kind": "socket" }
        }),
    )
    .await?;
    send_stream_fd(
        hub.as_raw_fd(),
        &12u32.to_be_bytes(),
        std::os::fd::AsFd::as_fd(&s_a),
    )?;
    assert_ping_pong(&mut hub, 1002).await?;
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);

    // 3. Zero-FD plain bytes after stream.open: daemon must fail closed (never accept).
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "params": { "stream_id": 13, "purpose": "print_camera", "fd_kind": "shm" }
        }),
    )
    .await?;
    hub.write_all(&13u32.to_be_bytes()).await?;
    hub.flush().await?;

    let session_res = timeout(Duration::from_secs(2), daemon_task).await??;
    assert!(
        session_res.is_err(),
        "expected fail-closed DaemonError on 0-FD stream.open, got {session_res:?}"
    );
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn owod_stream_open_prunes_finished_camera_tasks_across_max_streams() -> TestResult {
    struct FailThenSucceedProvider {
        fail_first: usize,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl CameraStreamProvider for FailThenSucceedProvider {
        async fn start_camera_stream(
            &self,
            _printer_id: Option<&str>,
        ) -> Result<CameraFrameStream, PrintError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call < self.fail_first {
                return Err(PrintError::LanLiveviewDisabled("offline".to_owned()));
            }
            let (tx, rx) = mpsc::channel(2);
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(CameraFrame {
                        format: CameraFrameFormat::Rgba,
                        bytes: vec![0x55; 4 * 4 * 4],
                        timestamp_ms: 99_999,
                        width: Some(4),
                        height: Some(4),
                    }))
                    .await;
                sleep(Duration::from_secs(5)).await;
            });
            Ok(rx)
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "owo-printd-cam-prune-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let models = ModelLibrary::open(dir.join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let provider = Arc::new(FailThenSucceedProvider {
        fail_first: MAX_CAMERA_SHM_STREAMS + 2,
        calls: AtomicUsize::new(0),
    });
    let (mut hub, daemon_sock) = UnixStream::pair()?;

    let daemon_task = tokio::spawn({
        let svc = Arc::clone(&svc);
        let provider: Arc<dyn CameraStreamProvider> = provider.clone();
        async move { run_daemon_session_with_camera(daemon_sock, svc, Some(provider)).await }
    });

    perform_mock_owod_handshake(&mut hub).await?;

    let shm = ShmCameraWriter::create_in(&dir.join("shm"), 4096)?;
    for idx in 1..=(MAX_CAMERA_SHM_STREAMS as u32 + 2) {
        write_json_frame(
            &mut hub,
            &json!({
                "type": "notify",
                "method": "stream.open",
                "params": { "stream_id": idx, "purpose": "print_camera", "fd_kind": "shm" }
            }),
        )
        .await?;
        send_stream_fd(hub.as_raw_fd(), &idx.to_be_bytes(), shm.fd())?;
        // Wait for the ping/pong round-trip so the spawned failure task completes before next open.
        assert_ping_pong(&mut hub, u64::from(idx)).await?;
        sleep(Duration::from_millis(5)).await;
    }

    // Next stream.open MUST succeed (proving finished slots were pruned and never leaked).
    let final_id = MAX_CAMERA_SHM_STREAMS as u32 + 3;
    write_json_frame(
        &mut hub,
        &json!({
            "type": "notify",
            "method": "stream.open",
            "params": { "stream_id": final_id, "purpose": "print_camera", "fd_kind": "shm" }
        }),
    )
    .await?;
    send_stream_fd(hub.as_raw_fd(), &final_id.to_be_bytes(), shm.fd())?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && shm.seq() < 2 {
        sleep(Duration::from_millis(10)).await;
    }
    assert!(
        shm.seq() >= 2,
        "expected camera frame after pruning finished tasks"
    );

    drop(hub);
    timeout(Duration::from_secs(2), daemon_task).await???;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn rtsp_session_teardown_and_stderr_tail_helpers_enforce_bounds() -> TestResult {
    let info = parse_rtsp_session_header("LIVE555;timeout=40")?;
    assert_eq!(info.session_id, "LIVE555");
    assert_eq!(keepalive_interval(info.timeout_secs), Duration::from_secs(20));
    assert_eq!(
        keepalive_interval(None),
        Duration::from_secs(DEFAULT_RTSP_KEEPALIVE_SECS)
    );
    let td = format_rtsp_session_request(
        "TEARDOWN",
        "rtsps://192.168.1.50:322/streaming/live/1",
        11,
        "LIVE555",
    );
    assert!(td.starts_with("TEARDOWN "));
    assert!(td.contains("Session: LIVE555\r\n"));

    let mut tail = StderrTailBuffer::new(FFMPEG_STDERR_TAIL_MAX_BYTES);
    tail.push_bytes(&vec![b'x'; FFMPEG_STDERR_TAIL_MAX_BYTES + 200]);
    tail.push_bytes(b"final error");
    let finished = tail.finish();
    assert_eq!(finished.len(), FFMPEG_STDERR_TAIL_MAX_BYTES);
    assert!(finished.ends_with("final error"));
    Ok(())
}

#[cfg(feature = "test-loopback")]
mod rtsps_loopback {
    use super::*;

    use owo_printd::bambu::{
        BambuCameraConfig, BambuCameraStreamer, RtspsDecoderMode, lan_crypto_provider,
    };
    use owo_printd::core::{
        AccessCode, CameraProtocol, CredentialStore, InMemoryCredentialStore, LanGuard,
        PrinterModel,
    };
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const TEST_SERIAL: &str = "01P00A450100001";
    const TEST_ACCESS_CODE: &str = "12345678";

    struct TestTlsMaterial {
        acceptor: TlsAcceptor,
        cert_sha256: String,
    }

    fn generate_loopback_tls() -> TestResult<TestTlsMaterial> {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let digest = Sha256::digest(cert_der.as_ref());
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut cert_sha256 = String::with_capacity(64);
        for &b in &digest {
            cert_sha256.push(char::from(HEX[usize::from(b >> 4)]));
            cert_sha256.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert.signing_key.serialize_der(),
        ));
        let server_cfg = ServerConfig::builder_with_provider(lan_crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        Ok(TestTlsMaterial {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            cert_sha256,
        })
    }

    fn test_credentials() -> TestResult<Arc<dyn CredentialStore>> {
        let store = InMemoryCredentialStore::new();
        store.set_access_code(TEST_SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
        Ok(Arc::new(store))
    }

    async fn read_rtsp_req<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut BufReader<R>,
    ) -> TestResult<Option<(String, String, Vec<(String, String)>)>> {
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = req_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let uri = parts.next().unwrap_or("").to_owned();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let k = reader.read_line(&mut line).await?;
            if k == 0 {
                break;
            }
            let t = line.trim_end_matches(['\r', '\n']);
            if t.is_empty() {
                break;
            }
            if let Some((name, val)) = t.split_once(':') {
                headers.push((name.trim().to_owned(), val.trim().to_owned()));
            }
        }
        Ok(Some((method, uri, headers)))
    }

    fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Builds a valid single-NAL H.264 RTP packet (IDR slice, marker bit set) wrapped in a
    /// `$` TCP-interleaved frame on channel 0.
    fn build_interleaved_h264_rtp_packet(seq: u16) -> Vec<u8> {
        let mut rtp = vec![
            0x80, // V=2
            0xE0, // M=1, PT=96
            (seq >> 8) as u8,
            (seq & 0xFF) as u8,
            0x00,
            0x00,
            0x00,
            (seq & 0xFF) as u8, // timestamp
            0x11,
            0x22,
            0x33,
            0x44, // SSRC
            0x65, // H.264 IDR NALU header (type 5)
            0x88,
            0x84,
            0x21,
            0xA0,
        ];
        let len = rtp.len() as u16;
        let mut frame = Vec::with_capacity(4 + rtp.len());
        frame.push(b'$');
        frame.push(0u8);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.append(&mut rtp);
        frame
    }

    async fn spawn_mock_rtsps_server(
        acceptor: TlsAcceptor,
        session_header: &'static str,
        stall_after_play: bool,
        pre_play_bytes: Vec<u8>,
    ) -> TestResult<(u16, mpsc::Receiver<String>, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (method_tx, method_rx) = mpsc::channel(32);

        let handle = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut reader = BufReader::new(tls);

            // Handshake: OPTIONS -> DESCRIBE -> SETUP -> PLAY
            let sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n";
            loop {
                let Ok(Some((method, _uri, headers))) = read_rtsp_req(&mut reader).await else {
                    return;
                };
                let cseq = find_header(&headers, "cseq").unwrap_or("1");
                let _ = method_tx.send(method.clone()).await;

                let resp = match method.as_str() {
                    "OPTIONS" => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"),
                    "DESCRIBE" => format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    ),
                    "SETUP" => format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: {session_header}\r\n\r\n"
                    ),
                    "PLAY" => format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: {session_header}\r\n\r\n"
                    ),
                    _ => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n"),
                };
                if method == "PLAY"
                    && !pre_play_bytes.is_empty()
                    && (reader.get_mut().write_all(&pre_play_bytes).await.is_err()
                        || reader.get_mut().flush().await.is_err())
                {
                    return;
                }
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err()
                    || reader.get_mut().flush().await.is_err()
                {
                    return;
                }
                if method == "PLAY" {
                    break;
                }
            }

            // Streaming phase: either stall immediately or trickle RTP packets while reading
            // inbound keep-alive OPTIONS and TEARDOWN requests.
            let mut seq: u16 = 1;
            let mut tick = tokio::time::interval(Duration::from_millis(60));
            loop {
                tokio::select! {
                    _ = tick.tick(), if !stall_after_play => {
                        let pkt = build_interleaved_h264_rtp_packet(seq);
                        seq = seq.wrapping_add(1);
                        if reader.get_mut().write_all(&pkt).await.is_err()
                            || reader.get_mut().flush().await.is_err()
                        {
                            break;
                        }
                    }
                    req = read_rtsp_req(&mut reader) => {
                        match req {
                            Ok(Some((method, _uri, headers))) => {
                                let cseq = find_header(&headers, "cseq").unwrap_or("10");
                                let session = find_header(&headers, "session").unwrap_or("");
                                let _ = method_tx.send(format!("{method}:{session}")).await;
                                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: {session}\r\n\r\n");
                                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                                let _ = reader.get_mut().flush().await;
                                if method == "TEARDOWN" {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
        });

        Ok((port, method_rx, handle))
    }

    #[tokio::test]
    async fn rtsps_client_sends_periodic_keepalive_and_clean_teardown_on_drop() -> TestResult {
        let tls = generate_loopback_tls()?;
        // timeout=2 => keepalive interval = 1s
        let (port, mut methods, server_task) =
            spawn_mock_rtsps_server(tls.acceptor, "SESS42;timeout=2", false, Vec::new()).await?;

        let guard = LanGuard::allow_loopback_for_tests();
        let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let mut cfg = BambuCameraConfig::new(
            addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            CameraProtocol::Rtsps322,
            Some(tls.cert_sha256),
        )?;
        cfg.decoder_mode = RtspsDecoderMode::RawAnnexB;
        cfg.stream_read_timeout = Duration::from_secs(3);

        let streamer = BambuCameraStreamer::new(cfg, test_credentials()?)?;
        let mut stream = streamer.start_stream().await?;

        // Drain initial 4 handshake methods (OPTIONS, DESCRIBE, SETUP, PLAY).
        let mut handshake = Vec::new();
        for _ in 0..4 {
            if let Some(m) = timeout(Duration::from_secs(2), methods.recv()).await? {
                handshake.push(m);
            }
        }
        assert_eq!(handshake, vec!["OPTIONS", "DESCRIBE", "SETUP", "PLAY"]);

        // Keep reading frames for ~1.3s so at least one periodic OPTIONS keep-alive fires.
        let mut saw_keepalive = false;
        let mut frames_received = 0usize;
        let keepalive_deadline = tokio::time::Instant::now() + Duration::from_millis(1_800);
        while tokio::time::Instant::now() < keepalive_deadline && !saw_keepalive {
            tokio::select! {
                frame = stream.recv() => {
                    if let Some(Ok(_)) = frame {
                        frames_received += 1;
                    }
                }
                m = methods.recv() => {
                    if m.as_deref() == Some("OPTIONS:SESS42") {
                        saw_keepalive = true;
                    }
                }
            }
        }
        assert!(frames_received >= 1, "expected RTP H.264 frames");
        assert!(saw_keepalive, "expected periodic OPTIONS keep-alive with Session: SESS42");

        // Drop the camera stream receiver and verify clean TEARDOWN is sent.
        drop(stream);
        let mut saw_teardown = false;
        let teardown_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < teardown_deadline {
            if let Ok(Some(m)) = timeout(Duration::from_millis(300), methods.recv()).await
                && m == "TEARDOWN:SESS42"
            {
                saw_teardown = true;
                break;
            }
        }
        assert!(saw_teardown, "expected clean TEARDOWN:SESS42 on stream drop");

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn rtsps_client_enforces_stall_timeout_and_sends_teardown() -> TestResult {
        let tls = generate_loopback_tls()?;
        let (port, mut methods, server_task) =
            spawn_mock_rtsps_server(tls.acceptor, "STALL99;timeout=60", true, Vec::new()).await?;

        let guard = LanGuard::allow_loopback_for_tests();
        let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let mut cfg = BambuCameraConfig::new(
            addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            CameraProtocol::Rtsps322,
            Some(tls.cert_sha256),
        )?;
        cfg.decoder_mode = RtspsDecoderMode::RawAnnexB;
        cfg.stream_read_timeout = Duration::from_millis(200);

        let streamer = BambuCameraStreamer::new(cfg, test_credentials()?)?;
        let mut stream = streamer.start_stream().await?;

        let item = timeout(Duration::from_secs(2), stream.recv())
            .await?
            .ok_or("expected stall error before EOF")?;
        let Err(PrintError::ProtocolError(msg)) = item else {
            return Err(format!("expected stall ProtocolError, got {item:?}").into());
        };
        assert!(
            msg.contains("stalled"),
            "expected stall diagnostic in error message, got: {msg}"
        );

        let mut saw_teardown = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(m)) = timeout(Duration::from_millis(200), methods.recv()).await
                && m == "TEARDOWN:STALL99"
            {
                saw_teardown = true;
                break;
            }
        }
        assert!(saw_teardown, "expected TEARDOWN after stall timeout");

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn rtsps_client_skips_interleaved_rtcp_frame_before_play_response() -> TestResult {
        let tls = generate_loopback_tls()?;
        // Real Bambu Lab H2C LIVE555 sends a 44-byte binary RTCP frame ($\x01\x00, + 0x80 0xC8...)
        // before PLAY's RTSP/1.0 200 OK.
        let mut rtcp_frame = Vec::with_capacity(4 + 44);
        rtcp_frame.extend_from_slice(b"$\x01\x00,");
        let mut rtcp_payload = vec![0xAAu8; 44];
        rtcp_payload[0] = 0x80;
        rtcp_payload[1] = 0xC8;
        rtcp_payload[2] = 0x00;
        rtcp_payload[3] = 0x06;
        rtcp_frame.extend_from_slice(&rtcp_payload);

        let (port, mut methods, server_task) =
            spawn_mock_rtsps_server(tls.acceptor, "H2CLIVE;timeout=60", false, rtcp_frame).await?;

        let guard = LanGuard::allow_loopback_for_tests();
        let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let mut cfg = BambuCameraConfig::new(
            addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            CameraProtocol::Rtsps322,
            Some(tls.cert_sha256),
        )?;
        cfg.decoder_mode = RtspsDecoderMode::RawAnnexB;
        cfg.stream_read_timeout = Duration::from_secs(3);

        let streamer = BambuCameraStreamer::new(cfg, test_credentials()?)?;
        let mut stream = streamer.start_stream().await?;

        let mut handshake = Vec::new();
        for _ in 0..4 {
            if let Some(m) = timeout(Duration::from_secs(2), methods.recv()).await? {
                handshake.push(m);
            }
        }
        assert_eq!(handshake, vec!["OPTIONS", "DESCRIBE", "SETUP", "PLAY"]);

        let frame = timeout(Duration::from_secs(2), stream.recv())
            .await?
            .ok_or("expected decoded H.264 Annex-B frame after PLAY")??;
        assert_eq!(frame.format, CameraFrameFormat::H264AnnexB);
        assert!(
            frame.bytes.starts_with(&[0x00, 0x00, 0x00, 0x01, 0x65]),
            "expected Annex-B IDR NALU payload, got {:?}",
            &frame.bytes[..frame.bytes.len().min(8)]
        );

        drop(stream);
        server_task.abort();
        Ok(())
    }
}
