// SPDX-License-Identifier: Apache-2.0

//! LAN-only Bambu Lab H2C MQTT-over-TLS (`:8883`), Implicit FTPS (`:990`), local camera
//! (`:322` RTSPS / `:6000` legacy JPEG-over-TLS) transports, and pinned TLS verifier.

pub mod backend;
pub mod camera;
pub mod ftps;
pub mod mqtt;
pub mod tls;
mod transport;

pub use backend::BambuLanBackend;
pub use camera::{
    BAMBU_CAMERA_USERNAME, BAMBU_LEGACY_CAMERA_PORT, BAMBU_RTSPS_PORT, BambuCameraConfig,
    BambuCameraStreamer, DEFAULT_CAMERA_CHANNEL_CAPACITY, H264RtpDepacketizer, HevcRtpDepacketizer,
    JPEG_EOI, JPEG_SOI, JpegStreamExtractor, LEGACY_AUTH_COMMAND, LEGACY_AUTH_MAGIC,
    LEGACY_AUTH_PACKET_LEN, LEGACY_FRAME_HEADER_LEN, LegacyAuthPacket, LegacyFrameHeader,
    MAX_FRAME_BYTES, MIN_JPEG_BYTES, RTSPS_STREAM_PATH, ResolvedCameraProtocol, RtspsDecoderMode,
    RtspsSdpInfo, RtspsVideoCodec, build_ffmpeg_videotoolbox_args,
    build_ffmpeg_videotoolbox_rgba_args, build_legacy_auth_packet, parse_legacy_frame_header,
    parse_sdp_video_track, read_legacy_frame, resolve_camera_protocol, validate_jpeg_frame,
};
pub use ftps::{
    BAMBU_FTPS_PORT, BAMBU_FTPS_USERNAME, BambuFtpsConfig, BambuFtpsUploader, DEFAULT_PLATE_INDEX,
    FTPS_IO_TIMEOUT_SECS, FTPS_MAX_LIST_BYTES, FTPS_MAX_LIST_ENTRIES, FTPS_UPLOAD_CHUNK_BYTES,
    MAX_REMOTE_SEGMENT_LEN, ResolvedUploadTarget, Validated3mfMeta, parse_pasv_response,
    resolve_upload_paths, sanitize_remote_dir, sanitize_remote_filename, validate_3mf_bytes,
    validate_3mf_file,
};
pub use mqtt::client::{BambuMqttClient, BambuMqttConfig, MqttSessionError};
pub use mqtt::commands::{build_command_bytes, build_command_json, validate_ams_mapping_preflight};
pub use mqtt::schema::{
    MAX_REPORT_PAYLOAD_BYTES, ReportOutcome, apply_report_patch, format_hms_code,
};
pub use mqtt::{
    BAMBU_MQTT_PORT, BAMBU_MQTT_USERNAME, HMS_ACS_COMMAND_VERIFICATION_ATTR,
    HMS_ACS_COMMAND_VERIFICATION_CODE, INITIAL_RECONNECT_BACKOFF_MS, LIGHT_NODE_CHAMBER,
    LIGHT_NODE_CHAMBER_2, LIGHT_NODE_WORK, MAX_RECONNECT_BACKOFF_MS, MQTT_KEEP_ALIVE_SECS,
    MQTT_MAX_PACKET_BYTES, report_topic, request_topic,
};
pub use tls::{
    PinnedLanCertVerifier, SHA256_FINGERPRINT_HEX_LEN, TlsPinMismatchRecord, build_lan_tls_config,
    constant_time_eq_32, lan_crypto_provider, parse_sha256_hex, sha256_hex,
};
