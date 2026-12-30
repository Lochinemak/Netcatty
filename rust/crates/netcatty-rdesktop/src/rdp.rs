//! RDP sessions on top of IronRDP.
//!
//! Scope: TLS + NLA (CredSSP with NTLM) logon with a user name and password,
//! graphics through the Graphics Pipeline (MS-RDPEGFX, with H.264) or,
//! when the server does not offer it, legacy bitmap updates, both decoded into
//! an RGBA framebuffer; keyboard and mouse input; dynamic resize through the
//! Display Control virtual channel (MS-RDPEDISP). Not implemented:
//! Kerberos, clipboard, audio and drive redirection.

use crate::net::{connect_tcp, with_handshake_timeout, CountingStream};
use crate::{
    clamp_desktop_size, ConnectOptions, EventSink, RemoteEvent, RemoteInput, SessionStats,
    STATS_INTERVAL,
};
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    ClientConnector, Config, ConnectionOutcome, ConnectionResult, ConnectorError,
    ConnectorErrorExt as _, ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize,
    ServerName,
};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::decode::{H264Decoder, OpenH264Decoder};
use ironrdp_egfx::pdu::{
    CapabilitiesV103Flags, CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitiesV10Flags,
    CapabilitiesV81Flags, CapabilitiesV8Flags, CapabilitySet,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::{
    ClientClusterData, ConnectionType, KeyboardType, RedirectionFlags, RedirectionVersion,
};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;
use ironrdp_pdu::WriteBuf;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{
    single_sequence_step_read, split_tokio_framed, FramedWrite, NetworkClient, TokioFramed,
};
use netcatty_core::{CoreError, CoreResult};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;

type TlsFramed = TokioFramed<ironrdp_tls::TlsStream<CountingStream<TcpStream>>>;

/// Desktop scale the server is told to use, in percent.
///
/// The desktop is requested at the pane's size in CSS pixels, so 100% makes
/// remote UI the same size as local UI. It has to be said explicitly: a
/// client that sends no scale factor gets whatever the account last used on
/// the console (say 150%), and the same pane then shows far less on one host
/// than on another.
const DESKTOP_SCALE_PERCENT: u32 = 100;

/// One wheel notch in RDP rotation units.
const WHEEL_NOTCH: i16 = 120;
const MAX_WHEEL_NOTCHES: i16 = 8;
/// Maximum number of MS-RDPBCGR Server Redirection hops followed per connect.
const MAX_REDIRECTIONS: usize = 4;

pub(crate) async fn run(
    options: &ConnectOptions,
    inputs: &mut UnboundedReceiver<RemoteInput>,
    sink: &EventSink,
) -> CoreResult<()> {
    // Bytes read off the socket, before TLS, for the session statistics.
    let bytes_in = Arc::new(AtomicU64::new(0));
    let (connection, framed) =
        with_handshake_timeout("RDP", connect(options, bytes_in.clone())).await?;
    session(connection, framed, inputs, sink, &bytes_in).await
}

/// Make sure rustls has a process-level crypto provider before the TLS
/// upgrade builds its `ClientConfig`.
///
/// rustls only picks a provider on its own when exactly one of its `ring` /
/// `aws-lc-rs` features is enabled. The application links other crates that
/// use rustls too (cloud sync through `reqwest`), and feature unification can
/// end up with both; `ClientConfig::builder()` then panics, which used to kill
/// the session task before it could report anything. Installing a provider
/// explicitly is independent of what the rest of the dependency tree enables.
///
/// The desktop app also calls this at startup, before any task can reach
/// rustls (v1.2.1 crash logs show the panic on a tokio worker).
pub fn ensure_crypto_provider() {
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    if CryptoProvider::get_default().is_none() {
        // Err only when another thread installed one first; either is fine.
        let _ = aws_lc_rs::default_provider().install_default();
    }
}

/// CredSSP may ask for a network round trip (Kerberos KDC, CRL fetch). Only
/// NTLM is supported here, which never does.
struct NoNetworkClient;

impl NetworkClient for NoNetworkClient {
    async fn send(&mut self, _request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::general(
            "Kerberos authentication is not supported; use an NTLM-capable account",
        ))
    }
}

#[cfg(test)]
fn build_config(options: &ConnectOptions) -> Config {
    build_config_with_security(options, true)
}

fn build_config_with_security(options: &ConnectOptions, enable_credssp: bool) -> Config {
    let domain = options
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .map(str::to_owned);
    let password = options.password.clone().unwrap_or_default();
    let autologon = !enable_credssp && !password.is_empty();

    Config {
        desktop_size: DesktopSize {
            width: clamp_desktop_size(options.width),
            height: clamp_desktop_size(options.height),
        },
        monitor_layout: None,
        desktop_scale_factor: DESKTOP_SCALE_PERCENT,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username: options.username.clone().unwrap_or_default(),
            password,
        },
        domain,
        client_build: 0,
        client_name: "Netcatty".to_owned(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: platform(),
        hardware_id: None,
        request_data: None,
        autologon,
        enable_audio_playback: false,
        enable_audio_capture: false,
        // IronRDP's default sets DISABLE_FULLWINDOWDRAG, which makes servers
        // paint only a wireframe while dragging windows. Clear that bit while
        // keeping menu-animation suppression and ClearType font smoothing.
        performance_flags: PerformanceFlags::DISABLE_MENUANIMATIONS
            | PerformanceFlags::ENABLE_FONT_SMOOTHING,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        // The server pointer is composited into the framebuffer, so the
        // renderer does not need a separate cursor channel.
        enable_server_pointer: true,
        pointer_software_rendering: true,
        multitransport_flags: None,
        // Offer the Graphics Pipeline. Its codecs are far cheaper for the
        // server than legacy bitmap updates, which Windows encodes on a single
        // thread: a large desktop used to saturate one core while dragging a
        // window.
        support_dyn_vc_gfx_protocol: true,
    }
}

fn platform() -> MajorPlatformType {
    if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    }
}

/// Parameters carried across a MS-RDPBCGR Server Redirection hop (including
/// GNOME Remote Desktop same-host handover).
#[derive(Default)]
struct RedirectionHop {
    session_id: Option<u32>,
    load_balance_info: Option<String>,
    password_cookie: Option<Vec<u8>>,
}

fn redirection_target_host(redirection: &ServerRedirectionPdu, fallback_host: &str) -> String {
    let pick = |candidate: Option<&String>| {
        candidate
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    pick(redirection.target_net_address.as_ref())
        .or_else(|| pick(redirection.target_fqdn.as_ref()))
        .or_else(|| pick(redirection.target_netbios_name.as_ref()))
        .unwrap_or_else(|| fallback_host.to_owned())
}

fn should_retry_tls_only(err: &ConnectorError) -> bool {
    matches!(err.kind(), ConnectorErrorKind::Negotiation(_))
}

enum ConnectAttemptError {
    RetryTlsOnly,
    Fatal(CoreError),
}

impl From<CoreError> for ConnectAttemptError {
    fn from(err: CoreError) -> Self {
        Self::Fatal(err)
    }
}

async fn connect_once(
    options: &ConnectOptions,
    bytes_in: Arc<AtomicU64>,
    enable_credssp: bool,
    hop: &RedirectionHop,
) -> Result<(ConnectionOutcome, TlsFramed), ConnectAttemptError> {
    let tcp = connect_tcp(&options.host, options.port).await?;
    let client_addr = tcp
        .local_addr()
        .map_err(|err| CoreError::network(format!("cannot read local address: {err}")))?;
    let tcp = CountingStream::new(tcp, bytes_in);

    let mut framed = TokioFramed::new(tcp);
    // DRDYNVC carries two dynamic channels: Display Control, through which
    // the server accepts resize requests, and the Graphics Pipeline. A server
    // without either simply never opens it: the desktop then keeps its
    // connect-time size (scaled by the renderer), or arrives as legacy
    // bitmap updates.
    let h264 = h264_decoder();
    let cluster_data = match hop.session_id {
        Some(session_id) => ClientClusterData {
            flags: RedirectionFlags::REDIRECTION_SUPPORTED
                | RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID,
            redirection_version: RedirectionVersion::V4,
            redirected_session_id: session_id,
        },
        None => ClientClusterData {
            flags: RedirectionFlags::REDIRECTION_SUPPORTED,
            redirection_version: RedirectionVersion::V4,
            redirected_session_id: 0,
        },
    };
    let mut connector = ClientConnector::new(
        build_config_with_security(options, enable_credssp),
        client_addr,
    )
    .with_cluster_data(cluster_data)
    .with_static_channel(
        DrdynvcClient::new()
            .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())))
            .with_dynamic_channel(GraphicsPipelineClient::new(
                Box::new(GraphicsPipeline {
                    h264: h264.is_some(),
                }),
                h264,
            )),
    );
    if let Some(load_balance_info) = &hop.load_balance_info {
        connector = connector.with_load_balance_info(load_balance_info.clone());
    }
    if let Some(cookie) = &hop.password_cookie {
        connector = connector.with_redirection_password_cookie(cookie.clone());
    }

    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|err| {
            if enable_credssp && should_retry_tls_only(&err) {
                ConnectAttemptError::RetryTlsOnly
            } else {
                ConnectAttemptError::Fatal(connector_error(err))
            }
        })?;

    // RDP servers almost always present a self-signed certificate, so the
    // chain is not validated (the same default as mstsc's "connect anyway").
    let tcp = framed.into_inner_no_leftover();
    ensure_crypto_provider();
    let (tls, certificate) = ironrdp_tls::upgrade(tcp, &options.host)
        .await
        .map_err(|err| CoreError::network(format!("RDP TLS handshake failed: {err}")))?;
    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&certificate)
        .ok_or_else(|| CoreError::network("RDP server certificate has no public key"))?
        .to_vec();

    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = TokioFramed::new(tls);

    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut NoNetworkClient,
        ServerName::new(options.host.clone()),
        server_public_key,
        None,
    )
    .await
    .map_err(|err| ConnectAttemptError::Fatal(connector_error(err)))?;

    Ok((outcome, framed))
}

async fn connect(
    options: &ConnectOptions,
    bytes_in: Arc<AtomicU64>,
) -> CoreResult<(ConnectionResult, TlsFramed)> {
    let mut current_options = options.clone();
    let mut hop = RedirectionHop::default();

    for redirect_count in 0..=MAX_REDIRECTIONS {
        let attempt = connect_once(&current_options, bytes_in.clone(), true, &hop).await;
        let (outcome, framed) = match attempt {
            Ok(result) => result,
            Err(ConnectAttemptError::RetryTlsOnly) => {
                tracing::info!(
                    host = %current_options.host,
                    "RDP server rejected CredSSP negotiation; retrying with TLS-only security"
                );
                match connect_once(&current_options, bytes_in.clone(), false, &hop).await {
                    Ok(result) => result,
                    Err(ConnectAttemptError::Fatal(err)) => return Err(err),
                    Err(ConnectAttemptError::RetryTlsOnly) => {
                        return Err(CoreError::network(
                            "RDP TLS-only negotiation retry failed",
                        ))
                    }
                }
            }
            Err(ConnectAttemptError::Fatal(err)) => return Err(err),
        };

        match outcome {
            ConnectionOutcome::Connected(connection) => return Ok((connection, framed)),
            ConnectionOutcome::Redirected(redirection) => {
                if redirect_count == MAX_REDIRECTIONS {
                    return Err(CoreError::network(
                        "RDP server exceeded maximum redirection hops",
                    ));
                }
                let next_host = redirection_target_host(&redirection, &current_options.host);
                tracing::info!(
                    from = %current_options.host,
                    to = %next_host,
                    session_id = redirection.session_id,
                    "following RDP server redirection"
                );
                current_options.host = next_host;
                if let Some(username) = redirection.username.filter(|v| !v.trim().is_empty()) {
                    current_options.username = Some(username);
                }
                if let Some(domain) = redirection.domain.filter(|v| !v.trim().is_empty()) {
                    current_options.domain = Some(domain);
                }
                let load_balance_info = redirection
                    .load_balance_info
                    .as_deref()
                    .map(|bytes| String::from_utf8_lossy(bytes).trim_end_matches('\0').to_owned())
                    .filter(|value| !value.is_empty());
                hop = RedirectionHop {
                    session_id: Some(redirection.session_id),
                    load_balance_info,
                    password_cookie: redirection.password,
                };
            }
        }
    }

    Err(CoreError::network(
        "RDP server exceeded maximum redirection hops",
    ))
}

async fn session(
    connection: ConnectionResult,
    framed: TlsFramed,
    inputs: &mut UnboundedReceiver<RemoteInput>,
    sink: &EventSink,
    bytes_in: &AtomicU64,
) -> CoreResult<()> {
    let (mut reader, mut writer) = split_tokio_framed(framed);
    let activation_factory = connection.activation_factory;

    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        connection.desktop_size.width,
        connection.desktop_size.height,
    );
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: connection.static_channels,
        user_channel_id: connection.user_channel_id,
        io_channel_id: connection.io_channel_id,
        message_channel_id: connection.message_channel_id,
        share_id: connection.share_id,
        compression_type: connection.compression_type,
        enable_server_pointer: connection.enable_server_pointer,
        pointer_software_rendering: connection.pointer_software_rendering,
    }
    .build();

    sink(RemoteEvent::Connected {
        width: image.width(),
        height: image.height(),
    });
    // Desktop size the renderer last heard about.
    let mut shown_size = (image.width(), image.height());

    let mut input_db = Database::new();
    let mut buttons = 0u8;
    let mut resize = ResizeRequest::new(image.width(), image.height());
    // Counters since the last `Stats` event. An RDP server pushes updates
    // unasked and each is sent as soon as it is decoded, so `requests` and
    // `buffer_us` stay 0.
    let mut stats = SessionStats::default();
    let mut stats_since = Instant::now();

    loop {
        let outputs = tokio::select! {
            frame = reader.read_pdu() => {
                let (action, payload) = frame
                    .map_err(|err| CoreError::network(format!("RDP connection lost: {err}")))?;
                let start = Instant::now();
                let outputs = stage
                    .process(&mut image, action, &payload, reader.last_read_at())
                    .map_err(session_error)?;
                stats.decode_us += start.elapsed().as_micros() as u64;
                outputs
            }
            input = inputs.recv() => {
                let Some(input) = input else { return Ok(()) };
                let events = match input {
                    // Repaint from the local framebuffer copy.
                    RemoteInput::Refresh => {
                        emit_regions(&image, full_region(&image), sink, &mut stats);
                        continue;
                    }
                    RemoteInput::Resize { width, height } => {
                        resize.want(width, height);
                        send_pending_resize(&mut stage, &mut resize, &mut writer).await?;
                        continue;
                    }
                    other => input_db.apply(operations(other, &mut buttons)),
                };
                stage
                    .process_fastpath_input(&mut image, &events)
                    .map_err(session_error)?
            }
            _ = tokio::time::sleep_until(stats_since + STATS_INTERVAL) => {
                sink(RemoteEvent::Stats(stats.take(&mut stats_since, bytes_in)));
                continue;
            }
        };

        // The exact regions this step changed. `GraphicsUpdate` only carries
        // their union, which for a window drag is most of the screen.
        let mut damage = Some(stage.take_damage_regions());

        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(frame) => writer
                    .write_all(&frame)
                    .await
                    .map_err(|err| CoreError::network(format!("RDP write failed: {err}")))?,
                ActiveStageOutput::GraphicsUpdate(union) => {
                    // Every region is sent with the first update of the step.
                    let Some(regions) = damage.take() else {
                        continue;
                    };
                    // A Graphics Pipeline `ResetGraphics` (how a GFX server
                    // answers a resize) reallocates the image in place; the
                    // renderer must resize its canvas before the repaint.
                    let size = (image.width(), image.height());
                    if size != shown_size {
                        shown_size = size;
                        sink(RemoteEvent::Resize {
                            width: size.0,
                            height: size.1,
                        });
                    }
                    // An empty list means "the union", one region.
                    stats.rects += regions.len().max(1) as u32;
                    stats.updates += 1;
                    emit_regions(&image, coalesce_regions(regions, &union), sink, &mut stats);
                }
                ActiveStageOutput::Terminate(reason) => {
                    tracing::info!(%reason, "RDP session terminated by the server");
                    return Err(CoreError::network(format!(
                        "RDP session ended: {}",
                        reason.description()
                    )));
                }
                ActiveStageOutput::DeactivateAll => {
                    // Deactivation-Reactivation Sequence: the server
                    // renegotiates capabilities, typically after a logon or a
                    // resolution change.
                    let mut activation = activation_factory.create();
                    let mut buf = WriteBuf::new();
                    loop {
                        let written =
                            single_sequence_step_read(&mut reader, &mut activation, &mut buf)
                                .await
                                .map_err(connector_error)?;
                        if written.size().is_some() {
                            writer.write_all(buf.filled()).await.map_err(|err| {
                                CoreError::network(format!("RDP write failed: {err}"))
                            })?;
                        }
                        if let ConnectionActivationState::Finalized {
                            desktop_size,
                            share_id,
                            static_channel_chunk_size,
                            enable_server_pointer,
                            pointer_software_rendering,
                            ..
                        } = activation.connection_activation_state()
                        {
                            image = DecodedImage::new(
                                PixelFormat::RgbA32,
                                desktop_size.width,
                                desktop_size.height,
                            );
                            if !stage.reactivate(
                                activation.io_channel_id(),
                                activation.user_channel_id(),
                                share_id,
                                enable_server_pointer,
                                pointer_software_rendering,
                                static_channel_chunk_size,
                            ) {
                                return Err(CoreError::network(
                                    "RDP reactivation negotiated an invalid channel chunk size",
                                ));
                            }
                            shown_size = (desktop_size.width, desktop_size.height);
                            sink(RemoteEvent::Resize {
                                width: desktop_size.width,
                                height: desktop_size.height,
                            });
                            break;
                        }
                    }
                }
                // Pointer shape, monitor layout and logon notifications are
                // not surfaced to the renderer.
                _ => {}
            }
        }

        // A resize asked for before the Display Control channel was ready
        // (the server opens it after logon) goes out as soon as it is.
        if resize.is_pending() {
            send_pending_resize(&mut stage, &mut resize, &mut writer).await?;
        }
    }
}

/// The H.264 decoder of the Graphics Pipeline: OpenH264, compiled into the
/// application. `None` when it cannot start; the pipeline then runs without
/// H.264 instead of failing the connection.
fn h264_decoder() -> Option<Box<dyn H264Decoder>> {
    match OpenH264Decoder::new() {
        Ok(decoder) => Some(Box::new(decoder)),
        Err(err) => {
            tracing::warn!(%err, "no H.264 decoder; RDP graphics fall back to the other codecs");
            None
        }
    }
}

/// Graphics Pipeline handler. `ActiveStage` composites everything the
/// pipeline decodes into the session image, so all this has to do is choose
/// the capabilities.
struct GraphicsPipeline {
    /// Whether an H.264 decoder was handed to the pipeline.
    h264: bool,
}

impl GraphicsPipelineHandler for GraphicsPipeline {
    fn capabilities(&self) -> Vec<CapabilitySet> {
        gfx_capabilities(self.h264)
    }

    fn on_capabilities_confirmed(&mut self, caps: &CapabilitySet) {
        tracing::info!(?caps, "RDP graphics pipeline negotiated");
    }
}

/// Every Graphics Pipeline version up to 10.7.
///
/// With an H.264 decoder the server may use AVC420 and AVC444, which cost it
/// far less than the other codecs for anything that moves. Without one,
/// every version is still offered, with H.264 turned off: left to its
/// defaults IronRDP would drop each version that implies H.264 and fall back
/// to 8.0 alone, whereas `AVC_DISABLED` lets the server pick a 10.x version
/// and its other codecs (Planar, ClearCodec, RemoteFX Progressive).
fn gfx_capabilities(h264: bool) -> Vec<CapabilitySet> {
    let v107 = if h264 {
        CapabilitiesV107Flags::empty()
    } else {
        CapabilitiesV107Flags::AVC_DISABLED
    };
    let v104 = if h264 {
        CapabilitiesV104Flags::empty()
    } else {
        CapabilitiesV104Flags::AVC_DISABLED
    };
    let v103 = if h264 {
        CapabilitiesV103Flags::empty()
    } else {
        CapabilitiesV103Flags::AVC_DISABLED
    };
    let v10 = if h264 {
        CapabilitiesV10Flags::empty()
    } else {
        CapabilitiesV10Flags::AVC_DISABLED
    };

    let mut caps = vec![
        CapabilitySet::V10_7 {
            flags: v107 | CapabilitiesV107Flags::SMALL_CACHE,
        },
        CapabilitySet::V10_6 {
            flags: v104 | CapabilitiesV104Flags::SMALL_CACHE,
        },
        CapabilitySet::V10_5 {
            flags: v104 | CapabilitiesV104Flags::SMALL_CACHE,
        },
        CapabilitySet::V10_4 {
            flags: v104 | CapabilitiesV104Flags::SMALL_CACHE,
        },
        CapabilitySet::V10_3 { flags: v103 },
        CapabilitySet::V10_2 {
            flags: v10 | CapabilitiesV10Flags::SMALL_CACHE,
        },
        CapabilitySet::V10 {
            flags: v10 | CapabilitiesV10Flags::SMALL_CACHE,
        },
    ];
    if h264 {
        // 8.1 exists for AVC420 alone.
        caps.push(CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
        });
    }
    caps.push(CapabilitySet::V8 {
        flags: CapabilitiesV8Flags::SMALL_CACHE,
    });
    caps
}

/// Most regions one step sends as separate frames. Each frame is one message
/// to the renderer, and past a few dozen the per-message cost outweighs the
/// pixels saved by not sending the union.
const MAX_FRAMES_PER_UPDATE: usize = 24;

/// Turn the changed regions of one step into the rectangles to send.
///
/// Graphics Pipeline codecs report many small regions (RemoteFX tiles are
/// 64×64), so runs of regions that share their rows and touch horizontally
/// are joined first. When that still leaves too many, or they cover most of
/// their union anyway, the union is sent instead.
fn coalesce_regions(
    mut regions: Vec<InclusiveRectangle>,
    union: &InclusiveRectangle,
) -> Vec<InclusiveRectangle> {
    if regions.is_empty() {
        return vec![union.clone()];
    }
    regions.sort_by_key(|r| (r.top, r.bottom, r.left));
    let mut joined: Vec<InclusiveRectangle> = Vec::with_capacity(regions.len());
    for region in regions {
        match joined.last_mut() {
            Some(last)
                if last.top == region.top
                    && last.bottom == region.bottom
                    && u32::from(region.left) <= u32::from(last.right) + 1 =>
            {
                last.right = last.right.max(region.right);
            }
            _ => joined.push(region),
        }
    }

    let area = |r: &InclusiveRectangle| {
        (u64::from(r.right.saturating_sub(r.left)) + 1)
            * (u64::from(r.bottom.saturating_sub(r.top)) + 1)
    };
    let covered: u64 = joined.iter().map(area).sum();
    if joined.len() > MAX_FRAMES_PER_UPDATE || covered * 4 >= area(union) * 3 {
        vec![union.clone()]
    } else {
        joined
    }
}

/// The desktop size the renderer wants, and what was last asked of the server.
///
/// Requests are deduplicated against the last *requested* size rather than the
/// current desktop size: resizing to A, then B, then back to A before the
/// server has switched must still end at A.
#[derive(Debug)]
struct ResizeRequest {
    wanted: Option<(u32, u32)>,
    requested: (u32, u32),
}

impl ResizeRequest {
    fn new(width: u16, height: u16) -> Self {
        Self {
            wanted: None,
            requested: MonitorLayoutEntry::adjust_display_size(width.into(), height.into()),
        }
    }

    /// Record a new wanted size, normalized to what MS-RDPEDISP accepts
    /// (200–8192 pixels, even width).
    fn want(&mut self, width: u16, height: u16) {
        let size = MonitorLayoutEntry::adjust_display_size(width.into(), height.into());
        self.wanted = (size != self.requested).then_some(size);
    }

    fn is_pending(&self) -> bool {
        self.wanted.is_some()
    }

    /// Encode the pending request with `encode`, which answers `None` while
    /// the channel is not ready; the request then stays pending.
    fn take_frame<E: std::fmt::Display>(
        &mut self,
        encode: impl FnOnce(u32, u32) -> Option<Result<Vec<u8>, E>>,
    ) -> Option<Vec<u8>> {
        let (width, height) = self.wanted?;
        match encode(width, height)? {
            Ok(frame) => {
                self.wanted = None;
                self.requested = (width, height);
                Some(frame)
            }
            Err(err) => {
                // Not worth ending the session over; the desktop stays scaled.
                tracing::warn!(%err, width, height, "RDP resize request could not be encoded");
                self.wanted = None;
                None
            }
        }
    }
}

async fn send_pending_resize<W: FramedWrite>(
    stage: &mut ActiveStage,
    resize: &mut ResizeRequest,
    writer: &mut W,
) -> CoreResult<()> {
    let frame = resize.take_frame(|width, height| {
        stage.encode_resize(width, height, Some(DESKTOP_SCALE_PERCENT), None)
    });
    if let Some(frame) = frame {
        writer
            .write_all(&frame)
            .await
            .map_err(|err| CoreError::network(format!("RDP write failed: {err}")))?;
    }
    Ok(())
}

/// Translate one renderer input into IronRDP input operations. Button state
/// arrives as a mask, IronRDP wants transitions, hence the diff against the
/// previous mask.
fn operations(input: RemoteInput, buttons: &mut u8) -> Vec<Operation> {
    match input {
        RemoteInput::Pointer {
            x,
            y,
            buttons: mask,
        } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x, y })];
            for (bit, button) in [
                (0b001, MouseButton::Left),
                (0b010, MouseButton::Middle),
                (0b100, MouseButton::Right),
            ] {
                match (*buttons & bit != 0, mask & bit != 0) {
                    (false, true) => ops.push(Operation::MouseButtonPressed(button)),
                    (true, false) => ops.push(Operation::MouseButtonReleased(button)),
                    _ => {}
                }
            }
            *buttons = mask & 0b111;
            ops
        }
        RemoteInput::Wheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x, y })];
            for (delta, is_vertical) in [(delta_y, true), (delta_x, false)] {
                let notches = delta.clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES);
                if notches != 0 {
                    ops.push(Operation::WheelRotations(WheelRotations {
                        is_vertical,
                        rotation_units: notches * WHEEL_NOTCH,
                    }));
                }
            }
            ops
        }
        RemoteInput::Key {
            down,
            keysym,
            scancode,
        } => {
            if scancode != 0 {
                let scancode = Scancode::from_u16(scancode);
                vec![if down {
                    Operation::KeyPressed(scancode)
                } else {
                    Operation::KeyReleased(scancode)
                }]
            } else if let Some(character) = keysym_to_char(keysym) {
                // No physical key: send the character itself.
                vec![if down {
                    Operation::UnicodeKeyPressed(character)
                } else {
                    Operation::UnicodeKeyReleased(character)
                }]
            } else {
                Vec::new()
            }
        }
        // Clipboard redirection is not implemented for RDP; `Refresh` and
        // `Resize` are handled by the caller.
        RemoteInput::Clipboard(_) | RemoteInput::Refresh | RemoteInput::Resize { .. } => Vec::new(),
    }
}

/// X11 keysym → character, for keysyms that denote a printable character:
/// Latin-1 keysyms equal their code point, others carry it in the low 24 bits
/// behind the `0x0100_0000` Unicode marker.
fn keysym_to_char(keysym: u32) -> Option<char> {
    let code = match keysym {
        0x20..=0x7E | 0xA0..=0xFF => keysym,
        0x0100_0000..=0x0110_FFFF => keysym - 0x0100_0000,
        _ => return None,
    };
    char::from_u32(code).filter(|c| !c.is_control())
}

/// The whole image, or `None` while it is empty.
fn full_region(image: &DecodedImage) -> Option<InclusiveRectangle> {
    let (width, height) = (image.width(), image.height());
    (width > 0 && height > 0).then(|| InclusiveRectangle {
        left: 0,
        top: 0,
        right: width - 1,
        bottom: height - 1,
    })
}

/// Send `regions` to the renderer, one frame event each, and count the
/// frames, their pixels and the time it took in `stats`.
fn emit_regions(
    image: &DecodedImage,
    regions: impl IntoIterator<Item = InclusiveRectangle>,
    sink: &EventSink,
    stats: &mut SessionStats,
) {
    let start = Instant::now();
    for region in regions {
        if let Some(pixels) = emit_region(image, &region, sink) {
            stats.frames_out += 1;
            stats.pixels_out += pixels;
        }
    }
    stats.send_us += start.elapsed().as_micros() as u64;
}

/// Send the pixels of `region` (inclusive bounds) as one frame event, and
/// answer how many pixels went out (`None` when nothing did).
fn emit_region(image: &DecodedImage, region: &InclusiveRectangle, sink: &EventSink) -> Option<u64> {
    let (x, y, width, height, rgba) = copy_region(
        image.data(),
        image.stride(),
        image.bytes_per_pixel(),
        image.width(),
        image.height(),
        region,
    )?;
    sink(RemoteEvent::Frame {
        x,
        y,
        width,
        height,
        rgba,
    });
    Some(u64::from(width) * u64::from(height))
}

/// Copy an inclusive rectangle out of a framebuffer into a tightly packed
/// opaque RGBA buffer. The rectangle is clipped to the framebuffer; `None`
/// when nothing is left or the buffer is not 4 bytes per pixel.
fn copy_region(
    data: &[u8],
    stride: usize,
    bytes_per_pixel: usize,
    image_width: u16,
    image_height: u16,
    region: &InclusiveRectangle,
) -> Option<(u16, u16, u16, u16, Vec<u8>)> {
    if bytes_per_pixel != 4 || image_width == 0 || image_height == 0 {
        return None;
    }
    let right = region.right.min(image_width - 1);
    let bottom = region.bottom.min(image_height - 1);
    if region.left > right || region.top > bottom {
        return None;
    }
    let width = right - region.left + 1;
    let height = bottom - region.top + 1;
    let row_len = usize::from(width) * 4;

    let mut rgba = Vec::with_capacity(row_len * usize::from(height));
    for row in region.top..=bottom {
        let start = usize::from(row) * stride + usize::from(region.left) * 4;
        rgba.extend_from_slice(data.get(start..start + row_len)?);
    }
    crate::make_opaque(&mut rgba);
    Some((region.left, region.top, width, height, rgba))
}

fn connector_error(err: ConnectorError) -> CoreError {
    let message = format!("{err:#}");
    let lowered = message.to_ascii_lowercase();
    if lowered.contains("credssp") || lowered.contains("logon") || lowered.contains("access denied")
    {
        CoreError::auth(format!("RDP authentication failed: {message}"))
    } else {
        CoreError::network(format!("RDP connection failed: {message}"))
    }
}

fn session_error(err: ironrdp_session::SessionError) -> CoreError {
    CoreError::network(format!("RDP session error: {err:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framebuffer(width: u16, height: u16) -> Vec<u8> {
        // Pixel (x, y) = [x, y, 7, 0]: alpha deliberately transparent.
        let mut data = Vec::new();
        for y in 0..height {
            for x in 0..width {
                data.extend_from_slice(&[x as u8, y as u8, 7, 0]);
            }
        }
        data
    }

    #[test]
    fn copy_region_packs_the_inclusive_rectangle_and_forces_alpha() {
        let data = framebuffer(4, 3);
        let region = InclusiveRectangle {
            left: 1,
            top: 1,
            right: 2,
            bottom: 2,
        };
        let (x, y, width, height, rgba) = copy_region(&data, 16, 4, 4, 3, &region).unwrap();
        assert_eq!((x, y, width, height), (1, 1, 2, 2));
        assert_eq!(
            rgba,
            vec![1, 1, 7, 255, 2, 1, 7, 255, 1, 2, 7, 255, 2, 2, 7, 255]
        );
    }

    #[test]
    fn emitted_regions_are_counted_in_the_stats() {
        use std::sync::Mutex;

        let image = DecodedImage::new(PixelFormat::RgbA32, 8, 4);
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sink_frames = frames.clone();
        let sink: EventSink = Arc::new(move |event| {
            if let RemoteEvent::Frame { width, height, .. } = event {
                sink_frames.lock().unwrap().push((width, height));
            }
        });
        let mut stats = SessionStats::default();

        // A full repaint, then a region that runs off the image and one
        // entirely outside it (clipped away, so not sent or counted).
        emit_regions(&image, full_region(&image), &sink, &mut stats);
        emit_regions(
            &image,
            [rect(6, 2, 20, 20), rect(30, 30, 31, 31)],
            &sink,
            &mut stats,
        );

        assert_eq!(*frames.lock().unwrap(), vec![(8, 4), (2, 2)]);
        assert_eq!(stats.frames_out, 2);
        assert_eq!(stats.pixels_out, 32 + 4);
        assert_eq!(
            full_region(&DecodedImage::new(PixelFormat::RgbA32, 0, 0)),
            None
        );
    }

    #[test]
    fn copy_region_clips_to_the_framebuffer() {
        let data = framebuffer(4, 3);
        let region = InclusiveRectangle {
            left: 3,
            top: 2,
            right: 50,
            bottom: 50,
        };
        let (x, y, width, height, rgba) = copy_region(&data, 16, 4, 4, 3, &region).unwrap();
        assert_eq!((x, y, width, height), (3, 2, 1, 1));
        assert_eq!(rgba, vec![3, 2, 7, 255]);

        let outside = InclusiveRectangle {
            left: 9,
            top: 0,
            right: 12,
            bottom: 1,
        };
        assert!(copy_region(&data, 16, 4, 4, 3, &outside).is_none());
        assert!(copy_region(&data, 12, 3, 4, 3, &region).is_none());
    }

    #[test]
    fn pointer_mask_changes_become_button_transitions() {
        let mut buttons = 0;
        let ops = operations(
            RemoteInput::Pointer {
                x: 10,
                y: 20,
                buttons: 0b101,
            },
            &mut buttons,
        );
        assert_eq!(ops.len(), 3);
        assert!(matches!(
            ops[0],
            Operation::MouseMove(MousePosition { x: 10, y: 20 })
        ));
        assert!(matches!(
            ops[1],
            Operation::MouseButtonPressed(MouseButton::Left)
        ));
        assert!(matches!(
            ops[2],
            Operation::MouseButtonPressed(MouseButton::Right)
        ));
        assert_eq!(buttons, 0b101);

        // Same mask again: movement only.
        let ops = operations(
            RemoteInput::Pointer {
                x: 11,
                y: 20,
                buttons: 0b101,
            },
            &mut buttons,
        );
        assert_eq!(ops.len(), 1);

        let ops = operations(
            RemoteInput::Pointer {
                x: 11,
                y: 20,
                buttons: 0b100,
            },
            &mut buttons,
        );
        assert!(matches!(
            ops[1],
            Operation::MouseButtonReleased(MouseButton::Left)
        ));
        assert_eq!(buttons, 0b100);
    }

    #[test]
    fn keys_prefer_the_scancode_and_fall_back_to_unicode() {
        let mut buttons = 0;
        let ops = operations(
            RemoteInput::Key {
                down: true,
                keysym: 0x61,
                scancode: 0x1E,
            },
            &mut buttons,
        );
        assert!(matches!(ops[..], [Operation::KeyPressed(code)] if code.as_u16() == 0x1E));

        let ops = operations(
            RemoteInput::Key {
                down: false,
                keysym: 0x0100_4E2D, // 中
                scancode: 0,
            },
            &mut buttons,
        );
        assert!(matches!(ops[..], [Operation::UnicodeKeyReleased('中')]));

        let ops = operations(
            RemoteInput::Key {
                down: true,
                keysym: 0xFFE1, // Shift_L has no character
                scancode: 0,
            },
            &mut buttons,
        );
        assert!(ops.is_empty());
    }

    #[test]
    fn wheel_is_clamped_and_converted_to_rotation_units() {
        let mut buttons = 0;
        let ops = operations(
            RemoteInput::Wheel {
                x: 1,
                y: 2,
                delta_x: 0,
                delta_y: -100,
            },
            &mut buttons,
        );
        assert_eq!(ops.len(), 2);
        assert!(matches!(
            ops[1],
            Operation::WheelRotations(WheelRotations {
                is_vertical: true,
                rotation_units: -960,
            })
        ));
    }

    fn encoded(width: u32, height: u32) -> Option<Result<Vec<u8>, String>> {
        Some(Ok(vec![width as u8, height as u8]))
    }

    #[test]
    fn resize_requests_are_normalized_and_deduplicated() {
        let mut resize = ResizeRequest::new(1280, 800);

        // The connect-time size is not requested again.
        resize.want(1280, 800);
        assert!(!resize.is_pending());

        // Odd widths are made even, sizes clamped to 200..=8192.
        resize.want(1001, 50);
        assert_eq!(resize.wanted, Some((1000, 200)));
        assert_eq!(resize.take_frame(encoded), Some(vec![1000u32 as u8, 200]));
        assert!(!resize.is_pending());
        assert_eq!(resize.requested, (1000, 200));

        // Back to the original size before the server switched: still sent.
        resize.want(1280, 800);
        assert_eq!(resize.wanted, Some((1280, 800)));
    }

    #[test]
    fn a_resize_waits_for_the_display_control_channel() {
        let mut resize = ResizeRequest::new(1280, 800);
        resize.want(1600, 900);

        // Channel not ready: nothing is sent and the request stays pending.
        assert_eq!(
            resize.take_frame(|_, _| None::<Result<Vec<u8>, String>>),
            None
        );
        assert!(resize.is_pending());

        // A newer size replaces the pending one.
        resize.want(1700, 1000);
        let mut sent = None;
        resize.take_frame(|width, height| {
            sent = Some((width, height));
            encoded(width, height)
        });
        assert_eq!(sent, Some((1700, 1000)));
        assert!(!resize.is_pending());
    }

    #[test]
    fn a_resize_that_cannot_be_encoded_is_dropped() {
        let mut resize = ResizeRequest::new(1280, 800);
        resize.want(1600, 900);
        assert_eq!(
            resize.take_frame(|_, _| Some(Err::<Vec<u8>, _>("bad layout".to_owned()))),
            None
        );
        assert!(!resize.is_pending());
        assert_eq!(resize.requested, (1280, 800));
    }

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> InclusiveRectangle {
        InclusiveRectangle {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn touching_tiles_in_a_row_are_joined_into_strips() {
        // Two rows of 64×64 tiles plus a lone tile far away.
        let regions = vec![
            rect(64, 0, 127, 63),
            rect(0, 0, 63, 63),
            rect(128, 0, 191, 63),
            rect(0, 64, 63, 127),
            rect(64, 64, 127, 127),
            rect(1000, 700, 1063, 763),
        ];
        let union = rect(0, 0, 1063, 763);
        assert_eq!(
            coalesce_regions(regions, &union),
            vec![
                rect(0, 0, 191, 63),
                rect(0, 64, 127, 127),
                rect(1000, 700, 1063, 763),
            ]
        );
    }

    #[test]
    fn regions_that_cover_most_of_their_union_are_sent_as_the_union() {
        let union = rect(0, 0, 99, 99);
        // Two halves with a one-row gap: 99% of the union.
        let regions = vec![rect(0, 0, 99, 48), rect(0, 50, 99, 99)];
        assert_eq!(coalesce_regions(regions, &union), vec![union.clone()]);

        // Too many separate regions: one message beats dozens.
        let scattered = (0..30u16)
            .map(|i| rect(i * 100, i * 10, i * 100 + 9, i * 10 + 9))
            .collect();
        let wide = rect(0, 0, 2909, 299);
        assert_eq!(coalesce_regions(scattered, &wide), vec![wide.clone()]);

        // No damage recorded: fall back to the union.
        assert_eq!(coalesce_regions(Vec::new(), &union), vec![union]);
    }

    #[test]
    fn sparse_regions_are_sent_on_their_own() {
        // A window drag: two small strips at opposite corners of a big union.
        let regions = vec![rect(0, 0, 199, 19), rect(1800, 1000, 1999, 1019)];
        let union = rect(0, 0, 1999, 1019);
        assert_eq!(coalesce_regions(regions.clone(), &union), regions);
    }

    #[test]
    fn the_graphics_pipeline_is_offered() {
        let config = build_config(&ConnectOptions {
            protocol: crate::RemoteProtocol::Rdp,
            host: "example.test".into(),
            port: 3389,
            username: Some("alice".into()),
            password: None,
            domain: None,
            width: 1280,
            height: 800,
        });
        assert!(config.support_dyn_vc_gfx_protocol);
    }

    /// Whether a capability set lets the server send H.264.
    fn allows_h264(cap: &CapabilitySet) -> bool {
        match cap {
            CapabilitySet::V10_7 { flags } => !flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
            CapabilitySet::V10_4 { flags }
            | CapabilitySet::V10_5 { flags }
            | CapabilitySet::V10_6 { flags } => {
                !flags.contains(CapabilitiesV104Flags::AVC_DISABLED)
            }
            CapabilitySet::V10_3 { flags } => !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
            CapabilitySet::V10 { flags } | CapabilitySet::V10_2 { flags } => {
                !flags.contains(CapabilitiesV10Flags::AVC_DISABLED)
            }
            CapabilitySet::V8_1 { flags } => flags.contains(CapabilitiesV81Flags::AVC420_ENABLED),
            // 8.0 has no H.264 at all.
            CapabilitySet::V8 { .. } => false,
            other => panic!("unexpected capability set {other:?}"),
        }
    }

    #[test]
    fn capabilities_follow_the_h264_decoder() {
        let with = gfx_capabilities(true);
        assert!(matches!(with.first(), Some(CapabilitySet::V10_7 { .. })));
        assert!(matches!(with.last(), Some(CapabilitySet::V8 { .. })));
        assert!(with
            .iter()
            .any(|cap| matches!(cap, CapabilitySet::V8_1 { .. })));
        for cap in &with[..with.len() - 1] {
            assert!(allows_h264(cap), "{cap:?} should allow H.264");
        }

        // No decoder: every version is still offered, none with H.264.
        let without = gfx_capabilities(false);
        assert!(matches!(without.first(), Some(CapabilitySet::V10_7 { .. })));
        assert!(matches!(without.last(), Some(CapabilitySet::V8 { .. })));
        for cap in &without {
            assert!(!allows_h264(cap), "{cap:?} would let the server send H.264");
        }
    }

    #[test]
    fn the_bundled_h264_decoder_decodes_a_real_stream() {
        use ironrdp_egfx::encode::{EncodeFrame, H264Encoder as _, OpenH264Encoder};

        // A 64×64 two-colour frame through the OpenH264 encoder: the decoder
        // gets a genuine Annex B stream.
        const SIZE: u32 = 64;
        let rgba = two_colour_frame(SIZE);
        let stream = OpenH264Encoder::new()
            .expect("encoder")
            .encode(EncodeFrame {
                data: &rgba,
                width: SIZE,
                height: SIZE,
            })
            .expect("encode");
        assert!(!stream.is_empty());

        let mut decoder = h264_decoder().expect("the bundled OpenH264 decoder starts");
        assert!(decoder.supports_yuv420(), "AVC444 needs the YUV planes");
        let frame = decoder.decode(&stream).expect("decode");
        assert_eq!((frame.width(), frame.height()), (SIZE, SIZE));

        let pixel = |x: u32, y: u32| {
            let at = ((y * SIZE + x) * 4) as usize;
            &frame.data()[at..at + 3]
        };
        // Lossy codec and a different YUV matrix on each side: check the
        // dominant channel, not exact values.
        let (left, right) = (pixel(8, 32), pixel(56, 32));
        assert!(
            left[0] > 150 && left[2] < 100,
            "left should be red: {left:?}"
        );
        assert!(
            right[2] > 150 && right[0] < 100,
            "right should be blue: {right:?}"
        );
    }

    /// Left half red, right half blue.
    fn two_colour_frame(size: u32) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((size * size * 4) as usize);
        for _ in 0..size {
            for x in 0..size {
                rgba.extend_from_slice(if x < size / 2 {
                    &[220, 20, 20, 255]
                } else {
                    &[20, 20, 220, 255]
                });
            }
        }
        rgba
    }

    #[test]
    fn an_h264_frame_from_a_graphics_pipeline_server_reaches_the_image() {
        use ironrdp_dvc::{DvcMessage, DvcProcessor as _};
        use ironrdp_egfx::encode::{EncodeFrame, H264Encoder as _, OpenH264Encoder};
        use ironrdp_egfx::pdu::{Avc420Region, CapabilitiesAdvertisePdu};
        use ironrdp_egfx::server::{
            GraphicsPipelineHandler as ServerHandler, GraphicsPipelineServer,
        };

        struct Server;
        impl ServerHandler for Server {
            fn capabilities_advertise(&mut self, _pdu: &CapabilitiesAdvertisePdu) {}
            fn on_ready(&mut self, _negotiated: &CapabilitySet) {}
        }

        const CHANNEL: u32 = 1;
        const SIZE: u16 = 64;
        let payloads = |messages: Vec<DvcMessage>| -> Vec<Vec<u8>> {
            messages
                .iter()
                .map(|message| ironrdp_core::encode_vec(message.as_ref()).expect("encode"))
                .collect()
        };

        // The session's own pipeline, exactly as `connect` builds it, against
        // IronRDP's Graphics Pipeline server.
        let mut client =
            GraphicsPipelineClient::new(Box::new(GraphicsPipeline { h264: true }), h264_decoder());
        let mut server = GraphicsPipelineServer::new(Box::new(Server));
        server.set_output_dimensions(SIZE, SIZE);
        server.start(CHANNEL).expect("server start");

        // Capability negotiation: the server must settle on H.264.
        let mut to_server = payloads(client.start(CHANNEL).expect("client start"));
        for _ in 0..8 {
            let mut to_client = Vec::new();
            for payload in to_server.drain(..) {
                to_client.extend(payloads(server.process(CHANNEL, &payload).expect("server")));
            }
            to_client.extend(payloads(server.drain_output()));
            if to_client.is_empty() {
                break;
            }
            for payload in to_client {
                to_server.extend(payloads(client.process(CHANNEL, &payload).expect("client")));
            }
        }
        assert!(server.is_ready());
        assert!(
            server.supports_avc420(),
            "negotiated {:?}",
            server.negotiated_capabilities()
        );

        // One AVC420 frame covering the whole surface.
        let stream = OpenH264Encoder::new()
            .expect("encoder")
            .encode(EncodeFrame {
                data: &two_colour_frame(SIZE.into()),
                width: SIZE.into(),
                height: SIZE.into(),
            })
            .expect("encode");
        let surface = server.create_surface(SIZE, SIZE).expect("surface");
        assert!(server.map_surface_to_output(surface, 0, 0));
        server
            .send_avc420_frame(
                surface,
                &stream,
                &[Avc420Region::full_frame(SIZE, SIZE, 22)],
                0,
            )
            .expect("frame queued");
        let mut acknowledged = false;
        for payload in payloads(server.drain_output()) {
            acknowledged |= !client
                .process(CHANNEL, &payload)
                .expect("client")
                .is_empty();
        }
        assert!(acknowledged, "the client acknowledges the frame");

        // What the session loop does after each PDU.
        let mut image = DecodedImage::new(PixelFormat::RgbA32, SIZE, SIZE);
        let composited = ironrdp_session::composite_graphics_pipeline(&mut client, &mut image)
            .expect("composite");
        assert!(
            !composited.regions.is_empty(),
            "the frame damaged the image"
        );

        let pixel = |x: usize, y: usize| {
            let at = y * image.stride() + x * 4;
            image.data()[at..at + 3].to_vec()
        };
        let (left, right) = (pixel(8, 32), pixel(56, 32));
        assert!(
            left[0] > 150 && left[2] < 100,
            "left should be red: {left:?}"
        );
        assert!(
            right[2] > 150 && right[0] < 100,
            "right should be blue: {right:?}"
        );
    }

    #[test]
    fn the_tls_client_config_can_be_built() {
        // Regression test for the RDP session that never left "connecting":
        // with two rustls crypto providers enabled by feature unification,
        // building the TLS config panicked inside the session task.
        ensure_crypto_provider();
        ensure_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        let config = ironrdp_tls::rustls_client_config(
            ironrdp_tls::CertificateValidation::default(),
            "desk.example.test",
            None,
        );
        assert!(config.is_ok(), "{:?}", config.err());
    }

    #[test]
    fn config_requests_nla_with_the_given_credentials() {
        let config = build_config_with_security(&ConnectOptions {
            protocol: crate::RemoteProtocol::Rdp,
            host: "example.test".into(),
            port: 3389,
            username: Some("alice".into()),
            password: Some("secret".into()),
            domain: Some("  ".into()),
            width: 10,
            height: 20_000,
        }, true);
        assert!(config.enable_tls && config.enable_credssp);
        // Full-window drag must stay enabled (#4854): IronRDP's default sets
        // DISABLE_FULLWINDOWDRAG, which turns window drags into wireframes.
        assert!(
            !config
                .performance_flags
                .contains(PerformanceFlags::DISABLE_FULLWINDOWDRAG)
        );
        assert!(config
            .performance_flags
            .contains(PerformanceFlags::ENABLE_FONT_SMOOTHING));
        // Without an explicit scale the server reuses the account's console
        // DPI, and hosts show different amounts of the same pane.
        assert_eq!(config.desktop_scale_factor, 100);
        assert_eq!(config.domain, None, "a blank domain is dropped");
        assert_eq!(config.desktop_size.width, crate::MIN_DESKTOP_SIZE);
        assert_eq!(config.desktop_size.height, crate::MAX_DESKTOP_SIZE);
        assert!(matches!(
            config.credentials,
            Credentials::UsernamePassword { ref username, ref password }
                if username == "alice" && password == "secret"
        ));

        let tls_only = build_config_with_security(
            &ConnectOptions {
                protocol: crate::RemoteProtocol::Rdp,
                host: "example.test".into(),
                port: 3389,
                username: Some("alice".into()),
                password: Some("secret".into()),
                domain: None,
                width: 1280,
                height: 800,
            },
            false,
        );
        assert!(tls_only.enable_tls && !tls_only.enable_credssp && tls_only.autologon);
    }
}
