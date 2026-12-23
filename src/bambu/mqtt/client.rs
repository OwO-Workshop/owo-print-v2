// SPDX-License-Identifier: Apache-2.0

//! Async LAN-only Bambu Lab MQTT-over-TLS (`:8883`) telemetry subscriber and command publisher.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rumqttc::{
    AsyncClient, ConnectReturnCode, ConnectionError, Event, EventLoop, MqttOptions, Packet, QoS,
    TlsConfiguration, TlsError, Transport,
};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tokio::time::{sleep, timeout};

use crate::bambu::mqtt::commands::build_command_bytes;
use crate::bambu::mqtt::schema::{ReportOutcome, apply_report_patch, is_ack_success};
use crate::bambu::mqtt::{
    BAMBU_MQTT_USERNAME, INITIAL_RECONNECT_BACKOFF_MS, MAX_RECONNECT_BACKOFF_MS,
    MQTT_KEEP_ALIVE_SECS, MQTT_MAX_PACKET_BYTES, report_topic, request_topic,
};
use crate::bambu::tls::{PinnedLanCertVerifier, build_lan_tls_config, parse_sha256_hex};
use crate::bambu::transport::spawn_utility_thread;
use crate::core::{
    CredentialStore, LanSocketAddr, PrintError, PrinterCommand, PrinterModel, PrinterTelemetry,
    local_network_denied_message_for_io, validate_printer_serial,
};

const MQTT_CHANNEL_CAPACITY: usize = 32;
const INITIAL_CONNECT_TIMEOUT_SECS: u64 = 10;
const INITIAL_STATUS_TIMEOUT_MS: u64 = 5_000;
const MQTT_SHUTDOWN_JOIN_TIMEOUT_MS: u64 = 500;
const MAX_MQTT_KEEP_ALIVE_SECS: u64 = u16::MAX as u64;

static CLIENT_SESSION_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Typed asynchronous error observed by the background MQTT event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSessionError {
    DeveloperModeRequired(String),
    LocalNetworkDenied(String),
    TlsPinMismatch { expected: String, actual: String },
    CommandFailed {
        command: Option<String>,
        sequence_id: Option<String>,
        result: String,
        reason: Option<String>,
    },
    ProtocolError(String),
}

impl MqttSessionError {
    #[must_use]
    pub fn to_print_error(&self) -> PrintError {
        match self {
            Self::DeveloperModeRequired(msg) => PrintError::DeveloperModeRequired(msg.clone()),
            Self::LocalNetworkDenied(msg) => PrintError::LocalNetworkDenied(msg.clone()),
            Self::TlsPinMismatch { expected, actual } => PrintError::TlsPinMismatch {
                expected: expected.clone(),
                actual: actual.clone(),
            },
            Self::CommandFailed { .. } => PrintError::ProtocolError(self.to_string()),
            Self::ProtocolError(msg) => PrintError::ProtocolError(msg.clone()),
        }
    }
}

impl fmt::Display for MqttSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeveloperModeRequired(msg) | Self::LocalNetworkDenied(msg) => f.write_str(msg),
            Self::TlsPinMismatch { expected, actual } => {
                write!(
                    f,
                    "TLS certificate pin mismatch (expected {expected}, got {actual})"
                )
            }
            Self::CommandFailed {
                command,
                sequence_id,
                result,
                reason,
            } => {
                let cmd = command.as_deref().unwrap_or("unknown");
                let seq = sequence_id.as_deref().unwrap_or("unknown");
                match reason.as_deref() {
                    Some(detail) => {
                        write!(
                            f,
                            "MQTT command '{cmd}' (sequence_id={seq}) rejected with result '{result}': {detail}"
                        )
                    }
                    None => {
                        write!(
                            f,
                            "MQTT command '{cmd}' (sequence_id={seq}) rejected with result '{result}'"
                        )
                    }
                }
            }
            Self::ProtocolError(msg) => f.write_str(msg),
        }
    }
}

/// Validated configuration for `BambuMqttClient`.
#[derive(Debug, Clone)]
pub struct BambuMqttConfig {
    pub addr: LanSocketAddr,
    pub serial: String,
    pub model: PrinterModel,
    pub tls_cert_sha256: Option<String>,
    pub keep_alive_secs: u64,
    pub initial_reconnect_backoff_ms: u64,
    pub max_reconnect_backoff_ms: u64,
    pub initial_status_timeout_ms: u64,
}

impl BambuMqttConfig {
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        model: PrinterModel,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let cfg = Self {
            addr,
            serial: serial.into(),
            model,
            tls_cert_sha256,
            keep_alive_secs: MQTT_KEEP_ALIVE_SECS,
            initial_reconnect_backoff_ms: INITIAL_RECONNECT_BACKOFF_MS,
            max_reconnect_backoff_ms: MAX_RECONNECT_BACKOFF_MS,
            initial_status_timeout_ms: INITIAL_STATUS_TIMEOUT_MS,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), PrintError> {
        validate_printer_serial(&self.serial)?;
        if let Some(ref pin) = self.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }
        if self.keep_alive_secs == 0 || self.keep_alive_secs > MAX_MQTT_KEEP_ALIVE_SECS {
            return Err(PrintError::ConfigError(format!(
                "keep_alive_secs must be 1..={MAX_MQTT_KEEP_ALIVE_SECS} (got {})",
                self.keep_alive_secs
            )));
        }
        if self.initial_reconnect_backoff_ms == 0 {
            return Err(PrintError::ConfigError(
                "initial_reconnect_backoff_ms must be >= 1".to_owned(),
            ));
        }
        if self.max_reconnect_backoff_ms < self.initial_reconnect_backoff_ms {
            return Err(PrintError::ConfigError(format!(
                "max_reconnect_backoff_ms ({}) must be >= initial_reconnect_backoff_ms ({})",
                self.max_reconnect_backoff_ms, self.initial_reconnect_backoff_ms
            )));
        }
        if self.initial_status_timeout_ms == 0 {
            return Err(PrintError::ConfigError(
                "initial_status_timeout_ms must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

struct ActiveSession {
    client: AsyncClient,
    verifier: Arc<PinnedLanCertVerifier>,
    shutdown_tx: watch::Sender<bool>,
    done_rx: Option<oneshot::Receiver<()>>,
    task: std::thread::JoinHandle<()>,
}

impl ActiveSession {
    async fn shutdown(mut self) {
        let _ = self.client.try_disconnect();
        self.shutdown_tx.send_replace(true);
        if let Some(done_rx) = self.done_rx.take() {
            let _ = timeout(Duration::from_millis(MQTT_SHUTDOWN_JOIN_TIMEOUT_MS), done_rx).await;
        }
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
    }
}

/// Async LAN-only Bambu Lab MQTT TLS (`:8883`) client.
pub struct BambuMqttClient {
    config: BambuMqttConfig,
    credentials: Arc<dyn CredentialStore>,
    report_topic: String,
    request_topic: String,
    sequence_id: Arc<AtomicU64>,
    telemetry_tx: watch::Sender<Option<PrinterTelemetry>>,
    error_tx: watch::Sender<Option<MqttSessionError>>,
    lifecycle_lock: AsyncMutex<()>,
    session: Mutex<Option<ActiveSession>>,
    tofu_fingerprint: Mutex<Option<String>>,
}

impl fmt::Debug for BambuMqttClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuMqttClient")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("model", &self.config.model)
            .finish_non_exhaustive()
    }
}

impl BambuMqttClient {
    pub fn new(
        config: BambuMqttConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        config.validate()?;
        let report_topic = report_topic(&config.serial)?;
        let request_topic = request_topic(&config.serial)?;

        let (telemetry_tx, _) = watch::channel(None);
        let (error_tx, _) = watch::channel(None);

        Ok(Self {
            config,
            credentials,
            report_topic,
            request_topic,
            sequence_id: Arc::new(AtomicU64::new(0)),
            telemetry_tx,
            error_tx,
            lifecycle_lock: AsyncMutex::new(()),
            session: Mutex::new(None),
            tofu_fingerprint: Mutex::new(None),
        })
    }

    pub async fn connect(&self) -> Result<(), PrintError> {
        let _lifecycle = self.lifecycle_lock.lock().await;

        if self.has_live_session()? {
            if self.telemetry_tx.borrow().is_none() {
                let mut telemetry_rx = self.telemetry_tx.subscribe();
                let mut error_rx = self.error_tx.subscribe();
                let _ = await_initial_telemetry(
                    &mut telemetry_rx,
                    &mut error_rx,
                    Duration::from_millis(self.config.initial_status_timeout_ms),
                )
                .await?;
            }
            return Ok(());
        }

        {
            let mut guard = self.session.lock().map_err(|_| {
                PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
            })?;
            let _ = guard.take();
        }
        self.telemetry_tx.send_replace(None);
        self.error_tx.send_replace(None);

        let access_code = self
            .credentials
            .get_access_code(&self.config.serial)?
            .ok_or_else(|| {
                PrintError::KeychainError(format!(
                    "missing LAN access code in credential store for printer '{}'",
                    self.config.serial
                ))
            })?;

        let tofu_pin = self
            .tofu_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            self.config
                .tls_cert_sha256
                .as_deref()
                .or(tofu_pin.as_deref()),
        )?);
        let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;

        let session_nonce = CLIENT_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let client_id = format!(
            "owo-print-{}-{}-{session_nonce}",
            self.config.serial,
            std::process::id()
        );
        let mut mqtt_options = MqttOptions::new(
            client_id,
            self.config.addr.ip().to_string(),
            self.config.addr.port(),
        );
        mqtt_options.set_credentials(BAMBU_MQTT_USERNAME, access_code.expose_secret());
        drop(access_code);

        mqtt_options.set_keep_alive(Duration::from_secs(self.config.keep_alive_secs));
        mqtt_options.set_max_packet_size(MQTT_MAX_PACKET_BYTES, MQTT_MAX_PACKET_BYTES);
        mqtt_options.set_transport(Transport::tls_with_config(TlsConfiguration::Rustls(
            tls_config,
        )));

        let (client, eventloop) = AsyncClient::new(mqtt_options, MQTT_CHANNEL_CAPACITY);

        let mut telemetry_rx = self.telemetry_tx.subscribe();
        let mut error_rx = self.error_tx.subscribe();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (connack_tx, connack_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let task = spawn_event_loop(
            EventLoopContext {
                eventloop,
                client: client.clone(),
                verifier: Arc::clone(&verifier),
                target: self.config.addr.to_string(),
                report_topic: self.report_topic.clone(),
                request_topic: self.request_topic.clone(),
                model: self.config.model.clone(),
                sequence_id: Arc::clone(&self.sequence_id),
                telemetry_tx: self.telemetry_tx.clone(),
                error_tx: self.error_tx.clone(),
                shutdown_rx,
                initial_backoff_ms: self.config.initial_reconnect_backoff_ms,
                max_backoff_ms: self.config.max_reconnect_backoff_ms,
            },
            connack_tx,
            done_tx,
        )?;

        let session = ActiveSession {
            client: client.clone(),
            verifier: Arc::clone(&verifier),
            shutdown_tx,
            done_rx: Some(done_rx),
            task,
        };

        let connack_res = connack_rx.await.map_err(|_| {
            PrintError::ProtocolError("MQTT worker thread exited before CONNACK".to_owned())
        })?;
        connack_res?;

        if let Some(fp) = verifier.captured_fingerprint_hex() {
            *self
                .tofu_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(fp);
        }

        if let Err(err) = subscribe_and_pushall(
            &client,
            &self.report_topic,
            &self.request_topic,
            &self.sequence_id,
            &self.config.model,
        )
        .await
        {
            session.shutdown().await;
            self.telemetry_tx.send_replace(None);
            return Err(err);
        }

        if let Err(err) = await_initial_telemetry(
            &mut telemetry_rx,
            &mut error_rx,
            Duration::from_millis(self.config.initial_status_timeout_ms),
        )
        .await
        {
            session.shutdown().await;
            self.telemetry_tx.send_replace(None);
            return Err(err);
        }

        let mut guard = self.session.lock().map_err(|_| {
            PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
        })?;
        *guard = Some(session);

        Ok(())
    }

    pub async fn disconnect(&self) -> Result<(), PrintError> {
        let _lifecycle = self.lifecycle_lock.lock().await;

        let active = {
            let mut guard = self.session.lock().map_err(|_| {
                PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
            })?;
            guard.take()
        };

        if let Some(session) = active {
            session.shutdown().await;
        }

        self.telemetry_tx.send_replace(None);
        Ok(())
    }

    #[must_use]
    pub fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telemetry_tx.subscribe()
    }

    #[must_use]
    pub fn error_receiver(&self) -> watch::Receiver<Option<MqttSessionError>> {
        self.error_tx.subscribe()
    }

    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        let guard = self.session.lock().ok()?;
        guard
            .as_ref()
            .and_then(|s| s.verifier.captured_fingerprint_hex())
    }

    pub async fn wait_for_initial_telemetry(
        &self,
        max_wait: Duration,
    ) -> Result<PrinterTelemetry, PrintError> {
        if !self.has_live_session()? {
            if let Some(err) = self.error_tx.borrow().clone() {
                return Err(err.to_print_error());
            }
            return Err(PrintError::ProtocolError(
                "MQTT client is not connected".to_owned(),
            ));
        }
        let mut telemetry_rx = self.telemetry_tx.subscribe();
        let mut error_rx = self.error_tx.subscribe();
        await_initial_telemetry(&mut telemetry_rx, &mut error_rx, max_wait).await
    }

    pub async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        let client = {
            let guard = self.session.lock().map_err(|_| {
                PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
            })?;
            match guard
                .as_ref()
                .filter(|s| !s.task.is_finished())
                .map(|s| s.client.clone())
            {
                Some(client) => client,
                None => {
                    if let Some(err) = self.error_tx.borrow().clone() {
                        return Err(err.to_print_error());
                    }
                    return Err(PrintError::ProtocolError(
                        "MQTT client is not connected".to_owned(),
                    ));
                }
            }
        };

        let current_telemetry = self.telemetry_tx.borrow().clone();

        if let PrinterCommand::StartProjectFile(ref req) = cmd
            && req.ams_mapping.is_some()
            && current_telemetry.is_none()
        {
            return Err(PrintError::InvalidAmsMapping(
                "cannot validate ams_mapping before initial printer telemetry is received"
                    .to_owned(),
            ));
        }

        let seq = next_sequence_id(&self.sequence_id);
        let payload =
            build_command_bytes(&cmd, seq, &self.config.model, current_telemetry.as_ref())?;

        client
            .publish(&self.request_topic, QoS::AtMostOnce, false, payload)
            .await
            .map_err(|err| PrintError::ProtocolError(format!("MQTT publish failed: {err}")))?;

        Ok(())
    }

    fn has_live_session(&self) -> Result<bool, PrintError> {
        let guard = self.session.lock().map_err(|_| {
            PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
        })?;
        Ok(guard.as_ref().is_some_and(|s| !s.task.is_finished()))
    }
}

struct EventLoopContext {
    eventloop: EventLoop,
    client: AsyncClient,
    verifier: Arc<PinnedLanCertVerifier>,
    target: String,
    report_topic: String,
    request_topic: String,
    model: PrinterModel,
    sequence_id: Arc<AtomicU64>,
    telemetry_tx: watch::Sender<Option<PrinterTelemetry>>,
    error_tx: watch::Sender<Option<MqttSessionError>>,
    shutdown_rx: watch::Receiver<bool>,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
}

async fn await_initial_connack(
    eventloop: &mut EventLoop,
    verifier: &PinnedLanCertVerifier,
    target: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), PrintError> {
    let connect_future = async {
        loop {
            if *shutdown_rx.borrow() {
                return Err(PrintError::ProtocolError(
                    "MQTT connect cancelled before CONNACK".to_owned(),
                ));
            }
            let poll_res = tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return Err(PrintError::ProtocolError(
                            "MQTT connect cancelled before CONNACK".to_owned(),
                        ));
                    }
                    continue;
                }
                res = eventloop.poll() => res,
            };
            match poll_res {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                    if ack.code == ConnectReturnCode::Success {
                        return Ok(());
                    }
                    return Err(PrintError::ProtocolError(format!(
                        "MQTT broker rejected connection: {:?}",
                        ack.code
                    )));
                }
                Ok(_) => {}
                Err(err) => {
                    if let Some(mismatch) = verifier.last_mismatch() {
                        return Err(PrintError::TlsPinMismatch {
                            expected: mismatch.expected,
                            actual: mismatch.actual,
                        });
                    }
                    if let ConnectionError::Io(io_err) | ConnectionError::Tls(TlsError::Io(io_err)) =
                        err
                    {
                        if let Some(msg) = local_network_denied_message_for_io(&io_err, target) {
                            return Err(PrintError::LocalNetworkDenied(msg));
                        }
                        return Err(PrintError::ProtocolError(format!(
                            "MQTT TLS connection failed: {io_err}"
                        )));
                    }
                    return Err(PrintError::ProtocolError(format!(
                        "MQTT TLS connection failed: {err}"
                    )));
                }
            }
        }
    };

    timeout(
        Duration::from_secs(INITIAL_CONNECT_TIMEOUT_SECS),
        connect_future,
    )
    .await
    .map_err(|_| PrintError::ProtocolError("timed out waiting for MQTT CONNACK".to_owned()))?
}

async fn subscribe_and_pushall(
    client: &AsyncClient,
    report_topic: &str,
    request_topic: &str,
    sequence_id: &AtomicU64,
    model: &PrinterModel,
) -> Result<(), PrintError> {
    client
        .subscribe(report_topic, QoS::AtMostOnce)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("MQTT subscribe failed: {err}")))?;

    let seq = next_sequence_id(sequence_id);
    let pushall_bytes = build_command_bytes(&PrinterCommand::PushAll, seq, model, None)?;
    client
        .publish(request_topic, QoS::AtMostOnce, false, pushall_bytes)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("MQTT pushall publish failed: {err}")))?;

    Ok(())
}

fn spawn_event_loop(
    mut ctx: EventLoopContext,
    connack_tx: oneshot::Sender<Result<(), PrintError>>,
    done_tx: oneshot::Sender<()>,
) -> Result<std::thread::JoinHandle<()>, PrintError> {
    spawn_utility_thread("owo-mqtt-loop", move || {
        let _done = done_tx;
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let _ = connack_tx.send(Err(PrintError::ProtocolError(format!(
                    "failed to build MQTT worker runtime: {err}"
                ))));
                return;
            }
        };

        runtime.block_on(async move {
            let connack = await_initial_connack(
                &mut ctx.eventloop,
                &ctx.verifier,
                &ctx.target,
                &mut ctx.shutdown_rx,
            )
            .await;
            let ok = connack.is_ok();
            if connack_tx.send(connack).is_err() || !ok {
                return;
            }

            let mut backoff_ms = ctx.initial_backoff_ms;

            loop {
                if *ctx.shutdown_rx.borrow() {
                    break;
                }

                let poll_result = tokio::select! {
                    biased;
                    res = ctx.shutdown_rx.changed() => {
                        if res.is_err() || *ctx.shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = ctx.eventloop.poll() => res,
                };

                if *ctx.shutdown_rx.borrow() {
                    break;
                }

                match poll_result {
                    Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                        backoff_ms = ctx.initial_backoff_ms;
                        if ack.code == ConnectReturnCode::Success {
                            let client = ctx.client.clone();
                            let report_topic = ctx.report_topic.clone();
                            let request_topic = ctx.request_topic.clone();
                            let sequence_id = Arc::clone(&ctx.sequence_id);
                            let model = ctx.model.clone();
                            let error_tx = ctx.error_tx.clone();
                            let shutdown_rx = ctx.shutdown_rx.clone();
                            tokio::spawn(async move {
                                if let Err(err) = subscribe_and_pushall(
                                    &client,
                                    &report_topic,
                                    &request_topic,
                                    &sequence_id,
                                    &model,
                                )
                                .await
                                    && !*shutdown_rx.borrow()
                                {
                                    error_tx.send_replace(Some(MqttSessionError::ProtocolError(
                                        err.to_string(),
                                    )));
                                }
                            });
                        } else {
                            ctx.error_tx.send_replace(Some(MqttSessionError::ProtocolError(
                                format!("MQTT broker rejected reconnect: {:?}", ack.code),
                            )));
                        }
                    }
                    Ok(Event::Incoming(Packet::Publish(publish))) => {
                        backoff_ms = ctx.initial_backoff_ms;
                        if publish.topic != ctx.report_topic {
                            continue;
                        }
                        let prev = ctx.telemetry_tx.borrow().clone();
                        match apply_report_patch(prev.as_ref(), &publish.payload) {
                            Ok(ReportOutcome::TelemetryUpdated(mut updated)) => {
                                updated.stamp_received();
                                ctx.telemetry_tx.send_replace(Some(*updated));
                            }
                            Ok(ReportOutcome::CommandAck {
                                command,
                                sequence_id,
                                result,
                                reason,
                            }) => {
                                if !is_ack_success(&result) {
                                    ctx.error_tx.send_replace(Some(
                                        MqttSessionError::CommandFailed {
                                            command,
                                            sequence_id,
                                            result,
                                            reason,
                                        },
                                    ));
                                }
                            }
                            Ok(ReportOutcome::Ignored) => {}
                            Err(PrintError::DeveloperModeRequired(msg)) => {
                                ctx.error_tx.send_replace(Some(
                                    MqttSessionError::DeveloperModeRequired(msg),
                                ));
                            }
                            Err(err) => {
                                ctx.error_tx
                                    .send_replace(Some(MqttSessionError::ProtocolError(
                                        err.to_string(),
                                    )));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        ctx.telemetry_tx.send_replace(None);
                        if let Some(mismatch) = ctx.verifier.last_mismatch() {
                            ctx.error_tx
                                .send_replace(Some(MqttSessionError::TlsPinMismatch {
                                    expected: mismatch.expected,
                                    actual: mismatch.actual,
                                }));
                            break;
                        }

                        let session_err = match err {
                            ConnectionError::Io(io_err)
                            | ConnectionError::Tls(TlsError::Io(io_err)) => {
                                match local_network_denied_message_for_io(&io_err, &ctx.target) {
                                    Some(msg) => MqttSessionError::LocalNetworkDenied(msg),
                                    None => MqttSessionError::ProtocolError(format!(
                                        "MQTT connection interrupted: {io_err}"
                                    )),
                                }
                            }
                            other => MqttSessionError::ProtocolError(format!(
                                "MQTT connection interrupted: {other}"
                            )),
                        };
                        ctx.error_tx.send_replace(Some(session_err));

                        let delay = Duration::from_millis(backoff_ms);
                        backoff_ms = backoff_ms.saturating_mul(2).min(ctx.max_backoff_ms);

                        tokio::select! {
                            biased;
                            res = ctx.shutdown_rx.changed() => {
                                if res.is_err() || *ctx.shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = sleep(delay) => {}
                        }
                    }
                }
            }
        });
    })
}

async fn await_initial_telemetry(
    telemetry_rx: &mut watch::Receiver<Option<PrinterTelemetry>>,
    error_rx: &mut watch::Receiver<Option<MqttSessionError>>,
    max_wait: Duration,
) -> Result<PrinterTelemetry, PrintError> {
    if let Some(telemetry) = telemetry_rx.borrow().clone() {
        return Ok(telemetry);
    }
    if let Some(err) = error_rx.borrow().clone()
        && is_initial_status_fatal(&err)
    {
        return Err(err.to_print_error());
    }

    let wait_future = async {
        loop {
            tokio::select! {
                res = telemetry_rx.changed() => {
                    if res.is_err() {
                        return Err(PrintError::ProtocolError(
                            "MQTT telemetry channel closed before initial push_status".to_owned(),
                        ));
                    }
                    if let Some(telemetry) = telemetry_rx.borrow().clone() {
                        return Ok(telemetry);
                    }
                }
                res = error_rx.changed() => {
                    if res.is_err() {
                        return Err(PrintError::ProtocolError(
                            "MQTT error channel closed before initial push_status".to_owned(),
                        ));
                    }
                    if let Some(err) = error_rx.borrow().clone()
                        && is_initial_status_fatal(&err)
                    {
                        return Err(err.to_print_error());
                    }
                }
            }
        }
    };

    timeout(max_wait, wait_future).await.map_err(|_| {
        PrintError::ProtocolError(
            "timed out waiting for initial push_status telemetry after MQTT connect".to_owned(),
        )
    })?
}

fn is_initial_status_fatal(err: &MqttSessionError) -> bool {
    matches!(
        err,
        MqttSessionError::DeveloperModeRequired(_)
            | MqttSessionError::LocalNetworkDenied(_)
            | MqttSessionError::TlsPinMismatch { .. }
            | MqttSessionError::CommandFailed { .. }
    )
}

fn next_sequence_id(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_status_treats_local_network_denied_as_fatal() {
        assert!(is_initial_status_fatal(&MqttSessionError::LocalNetworkDenied(
            "blocked".to_owned()
        )));
        assert!(!is_initial_status_fatal(&MqttSessionError::ProtocolError(
            "transient".to_owned()
        )));
    }
}
