// SPDX-License-Identifier: Apache-2.0

//! Async LAN-only Bambu Lab Implicit FTPS (`:990`) uploader with mandatory `vsftpd`
//! TLS session reuse (`ClientSessionMemoryCache` + identical `ServerName`), strict PASV
//! IP firewall enforcement, zeroized password buffers, and streaming chunked `STOR`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::ClientConfig;
use rustls::client::{ClientSessionMemoryCache, Resumption};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::bambu::ftps::validate::{
    MAX_REMOTE_SEGMENT_LEN, open_3mf_file, resolve_upload_paths, validate_open_3mf_file,
};
use crate::bambu::ftps::{
    BAMBU_FTPS_USERNAME, DEFAULT_PLATE_INDEX, FTPS_IO_TIMEOUT_SECS, FTPS_MAX_LIST_BYTES,
    FTPS_MAX_LIST_ENTRIES, FTPS_UPLOAD_CHUNK_BYTES,
};
use crate::bambu::tls::{PinnedLanCertVerifier, lan_crypto_provider, parse_sha256_hex};
use crate::bambu::transport::{
    encode_hex_lower, load_access_code, map_handshake_error, read_bounded_utf8_line,
    spawn_utility_thread,
};
use crate::core::{
    CredentialStore, LanSocketAddr, PrintError, ProgressCallback, UploadTarget,
    UploadedProjectFile, translate_lan_io_error, validate_printer_serial,
};

const FTPS_SESSION_CACHE_CAPACITY: usize = 32;
const FTPS_MAX_RESPONSE_LINE_BYTES: usize = 4096;
const FTPS_MAX_RESPONSE_LINES: usize = 64;
const FTPS_ERROR_REPLY_TIMEOUT_SECS: u64 = 2;

const FTP_CODE_DATA_ALREADY_OPEN: u16 = 125;
const FTP_CODE_FILE_OK_OPENING_DATA: u16 = 150;
const FTP_CODE_COMMAND_OK: u16 = 200;
const FTP_CODE_SERVICE_READY: u16 = 220;
const FTP_CODE_TRANSFER_COMPLETE: u16 = 226;
const FTP_CODE_ENTERING_PASSIVE: u16 = 227;
const FTP_CODE_USER_LOGGED_IN: u16 = 230;
const FTP_CODE_FILE_ACTION_OK: u16 = 250;
const FTP_CODE_NEED_PASSWORD: u16 = 331;

#[derive(Debug, Clone)]
pub struct BambuFtpsConfig {
    pub addr: LanSocketAddr,
    pub serial: String,
    pub tls_cert_sha256: Option<String>,
    pub io_timeout: Duration,
}

impl BambuFtpsConfig {
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let cfg = Self {
            addr,
            serial: serial.into(),
            tls_cert_sha256,
            io_timeout: Duration::from_secs(FTPS_IO_TIMEOUT_SECS),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), PrintError> {
        validate_printer_serial(&self.serial)?;
        if let Some(ref pin) = self.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }
        if self.io_timeout.is_zero() {
            return Err(PrintError::ConfigError(
                "FTPS io_timeout must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

pub struct BambuFtpsUploader {
    config: BambuFtpsConfig,
    credentials: Arc<dyn CredentialStore>,
    last_captured_fingerprint: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for BambuFtpsUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuFtpsUploader")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("io_timeout", &self.config.io_timeout)
            .finish_non_exhaustive()
    }
}

impl BambuFtpsUploader {
    pub fn new(
        config: BambuFtpsConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        config.validate()?;
        Ok(Self {
            config,
            credentials,
            last_captured_fingerprint: Arc::new(Mutex::new(None)),
        })
    }

    fn clone_for_worker(&self) -> Self {
        Self {
            config: self.config.clone(),
            credentials: Arc::clone(&self.credentials),
            last_captured_fingerprint: Arc::clone(&self.last_captured_fingerprint),
        }
    }

    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        self.last_captured_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub async fn upload_3mf(
        &self,
        local_path: &Path,
        target: UploadTarget,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.upload_3mf_for_plate(local_path, target, DEFAULT_PLATE_INDEX, on_progress)
            .await
    }

    pub async fn upload_3mf_for_plate(
        &self,
        local_path: &Path,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        let uploader = self.clone_for_worker();
        let path_owned = local_path.to_path_buf();
        run_on_utility_runtime("owo-ftps-upload", move || async move {
            let file = open_3mf_file(&path_owned)?;
            uploader
                .upload_open_3mf_inline(file, target, plate_index, on_progress)
                .await
        })
        .await
    }

    pub async fn upload_open_3mf(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        let uploader = self.clone_for_worker();
        run_on_utility_runtime("owo-ftps-upload", move || async move {
            uploader
                .upload_open_3mf_inline(file, target, plate_index, on_progress)
                .await
        })
        .await
    }

    async fn upload_open_3mf_inline(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        let resolved = resolve_upload_paths(&target)?;
        let (std_file, validated_meta) = validate_open_3mf_file(file, plate_index)?;
        let async_file = File::from_std(std_file);

        let mut session = self.login().await?;
        let stor_cmd = format!("STOR {}\r\n", resolved.remote_path);
        let mut data_tls = self.open_data_channel(&mut session, &stor_cmd).await?;

        let transfer_result = stream_file_to_data_socket(
            async_file,
            validated_meta.file_size,
            &mut data_tls,
            self.config.io_timeout,
            &on_progress,
        )
        .await;

        let (bytes_written, sha256_hex) = match transfer_result {
            Ok(outcome) => outcome,
            Err(data_err) => {
                drop(data_tls);
                return Err(surface_control_rejection_or(&mut session.ctrl, data_err).await);
            }
        };

        drop(data_tls);
        self.finish_transfer(session, "STOR completion").await?;

        Ok(UploadedProjectFile {
            remote_path: resolved.remote_path,
            project_url: resolved.project_url,
            bytes_written,
            sha256_hex,
        })
    }

    pub async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        let mut session = self.login().await?;
        let mut data_tls = self.open_data_channel(&mut session, "NLST\r\n").await?;

        let mut raw = Vec::new();
        let read = timeout(
            self.config.io_timeout,
            (&mut data_tls)
                .take(FTPS_MAX_LIST_BYTES as u64 + 1)
                .read_to_end(&mut raw),
        )
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS NLST data read timed out".to_owned()))?;
        drop(data_tls);
        if let Err(err) = read
            && err.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(surface_control_rejection_or(&mut session.ctrl, err.into()).await);
        }
        if raw.len() > FTPS_MAX_LIST_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "FTPS NLST listing exceeded {FTPS_MAX_LIST_BYTES} bytes"
            )));
        }
        self.finish_transfer(session, "NLST completion").await?;

        let text = String::from_utf8(raw)
            .map_err(|_| PrintError::ProtocolError("FTPS NLST listing is not UTF-8".to_owned()))?;
        Ok(printable_names(&text))
    }

    async fn login(&self) -> Result<ControlSession, PrintError> {
        let access_code = load_access_code(self.credentials.as_ref(), &self.config.serial)?;

        let effective_pin = self
            .config
            .tls_cert_sha256
            .clone()
            .or_else(|| self.captured_tls_fingerprint());
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            effective_pin.as_deref(),
        )?);
        let tls_config = build_ftps_tls_config(Arc::clone(&verifier))?;
        let connector = TlsConnector::from(Arc::clone(&tls_config));
        let server_name = ServerName::IpAddress(IpAddr::V4(self.config.addr.ip().addr()).into());

        let ctrl_tcp = timeout(
            self.config.io_timeout,
            TcpStream::connect(self.config.addr.to_socket_addr()),
        )
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!(
                "timed out connecting to FTPS control port {}",
                self.config.addr
            ))
        })?
        .map_err(|err| translate_lan_io_error(err, &self.config.addr.to_string()))?;

        let ctrl_tls = timeout(
            self.config.io_timeout,
            connector.connect(server_name.clone(), ctrl_tcp),
        )
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS control TLS handshake timed out".to_owned()))?
        .map_err(|err| map_handshake_error("FTPS control TLS handshake failed", &err))?;

        if let Some(fp) = verifier.captured_fingerprint_hex() {
            let mut guard = self
                .last_captured_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(fp);
        }

        let mut ctrl = BufReader::new(ctrl_tls);
        let greeting = read_ftp_reply(&mut ctrl, self.config.io_timeout).await?;
        expect_ftp_code(&greeting, &[FTP_CODE_SERVICE_READY], "FTPS greeting")?;

        let user_cmd = format!("USER {BAMBU_FTPS_USERNAME}\r\n");
        let user_reply =
            send_ftp_command(&mut ctrl, user_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(
            &user_reply,
            &[FTP_CODE_USER_LOGGED_IN, FTP_CODE_NEED_PASSWORD],
            "USER",
        )?;

        if user_reply.code == FTP_CODE_NEED_PASSWORD {
            let mut pass_cmd = Zeroizing::new(Vec::with_capacity(
                5 + access_code.expose_secret().len() + 2,
            ));
            pass_cmd.extend_from_slice(b"PASS ");
            pass_cmd.extend_from_slice(access_code.expose_secret().as_bytes());
            pass_cmd.extend_from_slice(b"\r\n");
            let pass_res = send_ftp_command(&mut ctrl, &pass_cmd, self.config.io_timeout).await;
            drop(pass_cmd);
            drop(access_code);
            let pass_reply = pass_res?;
            if pass_reply.code != FTP_CODE_USER_LOGGED_IN {
                return Err(PrintError::ProtocolError(format!(
                    "FTPS PASS rejected with code {}",
                    pass_reply.code
                )));
            }
        } else {
            drop(access_code);
        }

        let pbsz_reply = send_ftp_command(&mut ctrl, b"PBSZ 0\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pbsz_reply, &[FTP_CODE_COMMAND_OK], "PBSZ 0")?;

        let prot_reply = send_ftp_command(&mut ctrl, b"PROT P\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&prot_reply, &[FTP_CODE_COMMAND_OK], "PROT P")?;

        let type_reply = send_ftp_command(&mut ctrl, b"TYPE I\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&type_reply, &[FTP_CODE_COMMAND_OK], "TYPE I")?;

        Ok(ControlSession {
            ctrl,
            connector,
            server_name,
        })
    }

    async fn open_data_channel(
        &self,
        session: &mut ControlSession,
        transfer_cmd: &str,
    ) -> Result<TlsStream<TcpStream>, PrintError> {
        let ctrl = &mut session.ctrl;
        let pasv_reply = send_ftp_command(ctrl, b"PASV\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pasv_reply, &[FTP_CODE_ENTERING_PASSIVE], "PASV")?;

        let data_addr = parse_pasv_response(&pasv_reply.text, self.config.addr)?;

        let data_tcp = timeout(
            self.config.io_timeout,
            TcpStream::connect(data_addr.to_socket_addr()),
        )
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!(
                "timed out connecting to FTPS PASV data port {data_addr}"
            ))
        })?
        .map_err(|err| translate_lan_io_error(err, &data_addr.to_string()))?;

        let stage = transfer_cmd.split_whitespace().next().unwrap_or("transfer");
        let reply = send_ftp_command(ctrl, transfer_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(
            &reply,
            &[FTP_CODE_DATA_ALREADY_OPEN, FTP_CODE_FILE_OK_OPENING_DATA],
            stage,
        )?;

        let data_tls_res = timeout(
            self.config.io_timeout,
            session
                .connector
                .connect(session.server_name.clone(), data_tcp),
        )
        .await;
        match data_tls_res {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => {
                let mapped = map_handshake_error("FTPS data TLS handshake failed", &err);
                if matches!(mapped, PrintError::TlsPinMismatch { .. }) {
                    return Err(mapped);
                }
                Err(surface_control_rejection_or(&mut session.ctrl, mapped).await)
            }
            Err(_) => Err(surface_control_rejection_or(
                &mut session.ctrl,
                PrintError::ProtocolError("FTPS data TLS handshake timed out".to_owned()),
            )
            .await),
        }
    }

    async fn finish_transfer(
        &self,
        mut session: ControlSession,
        stage: &str,
    ) -> Result<(), PrintError> {
        let done_reply = read_ftp_reply(&mut session.ctrl, self.config.io_timeout).await?;
        expect_ftp_code(
            &done_reply,
            &[FTP_CODE_TRANSFER_COMPLETE, FTP_CODE_FILE_ACTION_OK],
            stage,
        )?;

        let _ = send_ftp_command(
            &mut session.ctrl,
            b"QUIT\r\n",
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
        )
        .await;
        let _ = timeout(
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
            session.ctrl.get_mut().shutdown(),
        )
        .await;
        Ok(())
    }
}

struct ControlSession {
    ctrl: BufReader<TlsStream<TcpStream>>,
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

fn printable_names(listing: &str) -> Vec<String> {
    let mut names: Vec<String> = listing
        .lines()
        .filter_map(|line| line.rsplit('/').next())
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_REMOTE_SEGMENT_LEN
                && !name.chars().any(char::is_control)
                && name.to_ascii_lowercase().ends_with(".3mf")
        })
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    names.truncate(FTPS_MAX_LIST_ENTRIES);
    names
}

async fn surface_control_rejection_or(
    ctrl: &mut BufReader<TlsStream<TcpStream>>,
    fallback: PrintError,
) -> PrintError {
    if let Ok(ctrl_reply) =
        read_ftp_reply(ctrl, Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS)).await
    {
        return PrintError::ProtocolError(format!(
            "FTPS transfer failed (server reply {}): {}",
            ctrl_reply.code, ctrl_reply.text
        ));
    }
    fallback
}

fn build_ftps_tls_config(
    verifier: Arc<PinnedLanCertVerifier>,
) -> Result<Arc<ClientConfig>, PrintError> {
    // Pin TLS 1.2 because Bambu's embedded vsftpd checks synchronous TLS 1.2 session reuse.
    let mut config = ClientConfig::builder_with_provider(lan_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed to configure FTPS TLS 1.2: {err}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(
        FTPS_SESSION_CACHE_CAPACITY,
    )));

    Ok(Arc::new(config))
}

pub fn parse_pasv_response(
    reply: &str,
    control_addr: LanSocketAddr,
) -> Result<LanSocketAddr, PrintError> {
    let open = reply.find('(').ok_or_else(|| {
        PrintError::ProtocolError(format!("malformed PASV reply (missing '('): {reply}"))
    })?;
    let close = reply[open + 1..].find(')').ok_or_else(|| {
        PrintError::ProtocolError(format!("malformed PASV reply (missing ')'): {reply}"))
    })?;
    let tuple = &reply[open + 1..open + 1 + close];

    let mut parts = tuple.split(',');
    let mut nums = [0u8; 6];
    for slot in &mut nums {
        let token = parts.next().ok_or_else(|| {
            PrintError::ProtocolError(format!("malformed PASV reply (expected 6 octets): {reply}"))
        })?;
        *slot = token.trim().parse::<u8>().map_err(|_| {
            PrintError::ProtocolError(format!("malformed PASV octet '{token}' in reply: {reply}"))
        })?;
    }
    if parts.next().is_some() {
        return Err(PrintError::ProtocolError(format!(
            "malformed PASV reply (trailing octets): {reply}"
        )));
    }

    let pasv_ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
    let pasv_port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);

    if pasv_ip != control_addr.ip().addr() {
        return Err(PrintError::NonLanAddressRejected(format!(
            "FTPS PASV response IP {pasv_ip} does not match pinned printer LAN IP {}",
            control_addr.ip()
        )));
    }

    control_addr.with_port(pasv_port)
}

#[derive(Debug)]
struct FtpReply {
    code: u16,
    text: String,
}

async fn send_ftp_command(
    ctrl: &mut BufReader<TlsStream<TcpStream>>,
    cmd_bytes: &[u8],
    io_timeout: Duration,
) -> Result<FtpReply, PrintError> {
    timeout(io_timeout, async {
        ctrl.get_mut().write_all(cmd_bytes).await?;
        ctrl.get_mut().flush().await
    })
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS control write timed out".to_owned()))??;

    read_ftp_reply(ctrl, io_timeout).await
}

async fn read_ftp_reply<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<FtpReply, PrintError> {
    let mut lines_read = 0usize;
    let mut expected_code: Option<u16> = None;

    loop {
        lines_read += 1;
        if lines_read > FTPS_MAX_RESPONSE_LINES {
            return Err(PrintError::ProtocolError(format!(
                "FTPS server exceeded maximum multi-line reply limit ({FTPS_MAX_RESPONSE_LINES})"
            )));
        }

        let line = read_bounded_utf8_line(reader, FTPS_MAX_RESPONSE_LINE_BYTES, io_timeout, "FTPS")
            .await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if let Some(code_str) = trimmed.get(0..3)
            && code_str.bytes().all(|b| b.is_ascii_digit())
            && let Ok(code) = code_str.parse::<u16>()
        {
            let sep = trimmed.as_bytes().get(3).copied();
            match expected_code {
                None => {
                    if sep == Some(b'-') {
                        expected_code = Some(code);
                    } else if sep.is_none() || sep == Some(b' ') {
                        return Ok(FtpReply {
                            code,
                            text: trimmed.to_owned(),
                        });
                    } else {
                        return Err(PrintError::ProtocolError(format!(
                            "malformed FTPS status line: {trimmed}"
                        )));
                    }
                }
                Some(want) => {
                    if code == want && (sep.is_none() || sep == Some(b' ')) {
                        return Ok(FtpReply {
                            code: want,
                            text: trimmed.to_owned(),
                        });
                    }
                }
            }
        } else if expected_code.is_none() {
            return Err(PrintError::ProtocolError(format!(
                "invalid FTPS reply without 3-digit status code: {trimmed}"
            )));
        }
    }
}

fn expect_ftp_code(reply: &FtpReply, allowed: &[u16], stage: &str) -> Result<(), PrintError> {
    if allowed.contains(&reply.code) {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "FTPS {stage} rejected with code {}: {}",
        reply.code, reply.text
    )))
}

async fn stream_file_to_data_socket(
    mut file: File,
    expected_total_bytes: u64,
    data_tls: &mut TlsStream<TcpStream>,
    io_timeout: Duration,
    on_progress: &ProgressCallback,
) -> Result<(u64, String), PrintError> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; FTPS_UPLOAD_CHUNK_BYTES];
    let mut bytes_sent = 0u64;

    loop {
        let read_len = file.read(&mut chunk).await?;
        if read_len == 0 {
            break;
        }
        let read_u64 = u64::try_from(read_len)
            .map_err(|_| PrintError::ProtocolError("FTPS chunk length overflows u64".to_owned()))?;
        let next_bytes_sent = bytes_sent.checked_add(read_u64).ok_or_else(|| {
            PrintError::ProtocolError("FTPS uploaded byte counter overflow".to_owned())
        })?;
        if next_bytes_sent > expected_total_bytes {
            return Err(PrintError::ProtocolError(format!(
                "local 3MF file grew during upload (expected {expected_total_bytes} bytes)"
            )));
        }

        let slice = &chunk[..read_len];
        hasher.update(slice);

        timeout(io_timeout, data_tls.write_all(slice))
            .await
            .map_err(|_| PrintError::ProtocolError("FTPS data write timed out".to_owned()))??;

        bytes_sent = next_bytes_sent;
        on_progress(bytes_sent, expected_total_bytes);
    }

    if bytes_sent != expected_total_bytes {
        return Err(PrintError::ProtocolError(format!(
            "local 3MF file truncated during upload (sent {bytes_sent} of {expected_total_bytes} bytes)"
        )));
    }

    timeout(io_timeout, data_tls.flush())
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS data flush timed out".to_owned()))??;

    // Embedded vsftpd may close the data TCP socket without a TLS close_notify before sending 226.
    match timeout(io_timeout, data_tls.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Err(PrintError::ProtocolError(
                "FTPS data shutdown timed out".to_owned(),
            ));
        }
    }

    let digest = hasher.finalize();
    Ok((bytes_sent, encode_hex_lower(&digest)))
}

async fn run_on_utility_runtime<T, Fut, F>(name: &str, make_fut: F) -> Result<T, PrintError>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = Result<T, PrintError>>,
    F: FnOnce() -> Fut + Send + 'static,
{
    let (res_tx, res_rx) = tokio::sync::oneshot::channel();
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let thread_name = name.to_owned();
    let _handle = spawn_utility_thread(name, move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let _ = res_tx.send(Err(PrintError::ProtocolError(format!(
                    "failed to build {thread_name} runtime: {err}"
                ))));
                return;
            }
        };

        let outcome = runtime.block_on(async move {
            tokio::select! {
                biased;
                _ = cancel_rx => Err(PrintError::ProtocolError(format!("{thread_name} cancelled"))),
                res = make_fut() => res,
            }
        });
        let _ = res_tx.send(outcome);
    })?;

    res_rx
        .await
        .map_err(|err| PrintError::ProtocolError(format!("{name} task failed: {err}")))?
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::bambu::transport::current_thread_qos_class;

    #[tokio::test]
    async fn ftps_utility_runtime_runs_at_qos_class_utility_without_mutating_caller()
    -> Result<(), PrintError> {
        let caller_before = current_thread_qos_class().map_err(|rc| {
            PrintError::ProtocolError(format!("pthread_get_qos_class_np failed: {rc}"))
        })?;
        let worker_qos = run_on_utility_runtime("owo-ftps-qos-test", || async {
            current_thread_qos_class().map_err(|rc| {
                PrintError::ProtocolError(format!("worker pthread_get_qos_class_np failed: {rc}"))
            })
        })
        .await?;
        let caller_after = current_thread_qos_class().map_err(|rc| {
            PrintError::ProtocolError(format!("pthread_get_qos_class_np failed: {rc}"))
        })?;

        assert_eq!(worker_qos, libc::qos_class_t::QOS_CLASS_UTILITY as u32);
        assert_eq!(caller_before, caller_after);
        Ok(())
    }
}
