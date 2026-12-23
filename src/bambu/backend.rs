// SPDX-License-Identifier: Apache-2.0

//! `BambuLanBackend`: one `PrinterBackend` composed of the LAN MQTT (`:8883`), Implicit FTPS
//! (`:990`) and local camera (`:322` / `:6000`) clients for a single printer.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;

use crate::bambu::camera::{
    BAMBU_LEGACY_CAMERA_PORT, BAMBU_RTSPS_PORT, BambuCameraConfig, BambuCameraStreamer,
    DEFAULT_SHM_CAMERA_HEIGHT, DEFAULT_SHM_CAMERA_WIDTH, MAX_FRAME_BYTES, ResolvedCameraProtocol,
    RtspsDecoderMode, resolve_camera_protocol,
};
use crate::bambu::ftps::{BambuFtpsConfig, BambuFtpsUploader};
use crate::bambu::mqtt::client::{BambuMqttClient, BambuMqttConfig, MqttSessionError};
use crate::core::{
    AccessCode, CameraFrameStream, CameraProtocol, CredentialStore, LanGuard, PrintError,
    PrinterBackend, PrinterBackendKind, PrinterCommand, PrinterProfile, PrinterTelemetry,
    ProgressCallback, UploadTarget, UploadedProjectFile,
};
use crate::shm_camera::{ShmCameraWriter, pump_camera_stream_to_shm_from_seq};

#[derive(Debug)]
pub struct BambuLanBackend {
    mqtt: BambuMqttClient,
    ftps: BambuFtpsUploader,
    camera: BambuCameraStreamer,
}

impl BambuLanBackend {
    pub fn new(
        mqtt: BambuMqttConfig,
        ftps: BambuFtpsConfig,
        camera: BambuCameraConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        Ok(Self {
            mqtt: BambuMqttClient::new(mqtt, Arc::clone(&credentials))?,
            ftps: BambuFtpsUploader::new(ftps, Arc::clone(&credentials))?,
            camera: BambuCameraStreamer::new(camera, credentials)?,
        })
    }

    pub fn from_profile(
        profile: &PrinterProfile,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        Self::from_profile_with_camera_max_bytes(profile, credentials, MAX_FRAME_BYTES)
    }

    /// Constructs a `BambuLanBackend` from a `PrinterProfile`, configuring RTSPS camera decode
    /// for `AutoVideoToolboxRgba` (1280x720 RGBA8) and honoring `camera_max_frame_bytes`
    /// (at least 16 MiB by default so 720p/1080p RGBA8 frames fit).
    pub fn from_profile_with_camera_max_bytes(
        profile: &PrinterProfile,
        credentials: Arc<dyn CredentialStore>,
        camera_max_frame_bytes: usize,
    ) -> Result<Self, PrintError> {
        if profile.backend != PrinterBackendKind::BambuLan {
            return Err(PrintError::ConfigError(format!(
                "printer '{}' is not a bambu-lan printer",
                profile.id
            )));
        }
        let guard = LanGuard::strict();
        let pin = profile.tls_cert_sha256.clone();
        let camera_mode = match profile.camera_port {
            Some(BAMBU_RTSPS_PORT) => CameraProtocol::Rtsps322,
            Some(BAMBU_LEGACY_CAMERA_PORT) => CameraProtocol::LegacyJpeg6000,
            _ => CameraProtocol::Auto,
        };
        let camera_port = profile
            .camera_port
            .unwrap_or_else(|| resolve_camera_protocol(&profile.model, camera_mode).default_port());
        let credentials: Arc<dyn CredentialStore> = match profile.keychain_account {
            Some(ref account) => Arc::new(AccountAlias {
                inner: credentials,
                account: account.clone(),
            }),
            None => credentials,
        };
        let mut camera_cfg = BambuCameraConfig::new(
            guard.socket_addr(profile.lan_ip, camera_port)?,
            profile.serial.clone(),
            profile.model.clone(),
            camera_mode,
            pin.clone(),
        )?;
        camera_cfg.max_frame_bytes = camera_max_frame_bytes;
        if camera_cfg.resolved_protocol() == ResolvedCameraProtocol::Rtsps322 {
            camera_cfg.decoder_mode = RtspsDecoderMode::AutoVideoToolboxRgba {
                width: DEFAULT_SHM_CAMERA_WIDTH,
                height: DEFAULT_SHM_CAMERA_HEIGHT,
            };
        }
        camera_cfg.validate()?;

        Self::new(
            BambuMqttConfig::new(
                guard.socket_addr(profile.lan_ip, profile.mqtt_port)?,
                profile.serial.clone(),
                profile.model.clone(),
                pin.clone(),
            )?,
            BambuFtpsConfig::new(
                guard.socket_addr(profile.lan_ip, profile.ftps_port)?,
                profile.serial.clone(),
                pin,
            )?,
            camera_cfg,
            credentials,
        )
    }

    /// Starts a live camera stream configured to sink decoded RGBA8 frames directly into `writer`
    /// without per-frame channel buffer allocations.
    pub async fn start_camera_stream_to_shm(
        &self,
        writer: Arc<ShmCameraWriter>,
    ) -> Result<CameraFrameStream, PrintError> {
        self.camera.start_stream_to_shm(writer).await
    }

    /// Starts an on-demand live camera stream and spawns a background pump writing `OWOR` RGBA8
    /// frames into `writer` until `cancel` fires or the camera stream ends.
    pub async fn spawn_shm_camera_pump(
        &self,
        writer: Arc<ShmCameraWriter>,
        cancel: watch::Receiver<bool>,
    ) -> Result<tokio::task::JoinHandle<Result<u64, PrintError>>, PrintError> {
        let start_seq = writer.seq();
        let stream = self.start_camera_stream_to_shm(Arc::clone(&writer)).await?;
        Ok(tokio::spawn(pump_camera_stream_to_shm_from_seq(
            stream, writer, cancel, start_seq,
        )))
    }

    /// Returns a watch receiver for asynchronous MQTT session errors, including failed
    /// `CommandAck` replies, ACS Developer Mode rejections, and TLS pin mismatches.
    #[must_use]
    pub fn error_receiver(&self) -> watch::Receiver<Option<MqttSessionError>> {
        self.mqtt.error_receiver()
    }
}

#[async_trait]
impl PrinterBackend for BambuLanBackend {
    async fn connect(&self) -> Result<(), PrintError> {
        self.mqtt.connect().await
    }

    async fn disconnect(&self) -> Result<(), PrintError> {
        self.mqtt.disconnect().await
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.mqtt.telemetry_receiver()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        self.mqtt.send_command(cmd).await
    }

    async fn upload_3mf(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.ftps
            .upload_open_3mf(file, target, plate_index, on_progress)
            .await
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        self.camera.start_stream().await
    }

    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        self.ftps.list_files().await
    }
}

struct AccountAlias {
    inner: Arc<dyn CredentialStore>,
    account: String,
}

impl CredentialStore for AccountAlias {
    fn set_access_code(&self, _serial: &str, code: &AccessCode) -> Result<(), PrintError> {
        self.inner.set_access_code(&self.account, code)
    }

    fn get_access_code(&self, _serial: &str) -> Result<Option<AccessCode>, PrintError> {
        self.inner.get_access_code(&self.account)
    }

    fn delete_access_code(&self, _serial: &str) -> Result<(), PrintError> {
        self.inner.delete_access_code(&self.account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{FleetConfig, InMemoryCredentialStore};

    fn profile(extra: &str) -> Result<PrinterProfile, PrintError> {
        let fleet = FleetConfig::from_toml(&format!(
            "schema_version = 1\n[printers.h2c]\nlan_ip = \"192.168.1.50\"\nserial = \"01P00A450100001\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n{extra}\n"
        ))?;
        fleet
            .printers
            .into_iter()
            .next()
            .ok_or_else(|| PrintError::ConfigError("no printer parsed".to_owned()))
    }

    #[test]
    fn from_profile_builds_strict_lan_clients_and_honours_keychain_account()
    -> Result<(), PrintError> {
        let store = Arc::new(InMemoryCredentialStore::new());
        store.set_access_code("studio-h2c", &AccessCode::parse("12345678")?)?;

        let backend = BambuLanBackend::from_profile(
            &profile("keychain_account = \"studio-h2c\"\ncamera_port = 6000")?,
            store.clone(),
        )?;
        let debug = format!("{backend:?}");
        assert!(debug.contains("port: 8883"), "{debug}");
        assert!(debug.contains("port: 990"), "{debug}");
        assert!(debug.contains("port: 6000"), "{debug}");
        assert!(debug.contains("LegacyJpeg6000"), "{debug}");
        assert!(!debug.contains("12345678"));

        let default_ports =
            BambuLanBackend::from_profile(&profile("")?, Arc::new(InMemoryCredentialStore::new()))?;
        assert!(format!("{default_ports:?}").contains("port: 322"));
        assert_eq!(
            default_ports.camera.config().decoder_mode,
            RtspsDecoderMode::AutoVideoToolboxRgba {
                width: DEFAULT_SHM_CAMERA_WIDTH,
                height: DEFAULT_SHM_CAMERA_HEIGHT,
            }
        );
        assert!(default_ports.camera.config().max_frame_bytes >= 16 * 1024 * 1024);

        // Legacy :6000 cameras must not be forced into RGBA dimension caps.
        let legacy_low_cap = BambuLanBackend::from_profile_with_camera_max_bytes(
            &profile("camera_port = 6000")?,
            Arc::new(InMemoryCredentialStore::new()),
            2 * 1024 * 1024,
        )?;
        assert_eq!(
            legacy_low_cap.camera.config().decoder_mode,
            RtspsDecoderMode::AutoVideoToolbox
        );
        Ok(())
    }
}
