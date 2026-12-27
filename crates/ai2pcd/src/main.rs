//! Cross-platform AI2PC daemon binary entrypoint (`ai2pcd`).

use std::{
    env,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use ai2pc_core::{
    boxes_to_bounding_boxes, build_hierarchy, infer_visual_states, print_tree, CaretTracker,
    InferenceContext,
};
use ai2pc_pal::{AccessibilityBridge, InputInjector, OcrTimings, ScreenCapture, TextRecognizer};
use ai2pc_protocol::diff::{FrameOutput, StateTracker};
use ai2pc_protocol::ipc::IpcMessage;
use ai2pc_protocol::scene::{attach_taint, build_scene_graph_v2, print_scene_graph};
use ai2pcd::cli::{
    default_ipc_endpoint, generate_csprng_token, parse_args, print_help, probe_status,
    write_user_token_file, Command, DEFAULT_TCP_ADDR,
};
use ai2pcd::io_bus::{self, IoBus};
use ai2pcd::ipc::{CropJob, IpcServer, SecurityConfig};
use ai2pcd::memory::MemoryStore;
use ai2pcd::safety::SafetyMonitor;

const HWND_TRACKER_CAPACITY: usize = 16;

/// Bounded LRU per-window `StateTracker` cache so alt-tabbing preserves generational IDs.
struct HwndTrackerCache {
    capacity: usize,
    entries: Vec<(isize, StateTracker)>,
}

impl HwndTrackerCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Vec::with_capacity(capacity.max(1)),
        }
    }

    fn get_or_insert(&mut self, hwnd: isize) -> &mut StateTracker {
        if let Some(pos) = self.entries.iter().position(|(h, _)| *h == hwnd) {
            let entry = self.entries.remove(pos);
            self.entries.push(entry);
        } else {
            if self.entries.len() >= self.capacity {
                let (_, mut evicted) = self.entries.remove(0);
                evicted.reset();
            }
            self.entries.push((hwnd, StateTracker::new()));
        }
        &mut self.entries.last_mut().unwrap().1
    }

    #[allow(dead_code)]
    fn reset_all(&mut self) {
        for (_, tracker) in &mut self.entries {
            tracker.reset();
        }
        self.entries.clear();
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    ai2pc_pal::platform::init_process_dpi();

    let args: Vec<String> = env::args().collect();
    let command = parse_args(&args);

    match command {
        Command::Help => {
            print_help();
            return Ok(());
        }
        Command::Error(msg) => {
            eprintln!("error: {msg}\n");
            print_help();
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg).into());
        }
        Command::Status { pipe_name } => return probe_status(&pipe_name),
        _ => {}
    }

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    log::info!(
        "ai2pcd {} core {}",
        env!("CARGO_PKG_VERSION"),
        ai2pc_core::VERSION
    );

    if let Command::Bench { iterations, .. } = command {
        #[cfg(target_os = "windows")]
        return ai2pc_pal::windows::compute::run_d3d11_benchmark(iterations as u32, 1920, 1080);
        #[cfg(not(target_os = "windows"))]
        return ai2pc_pal::platform::run_benchmark(iterations as u32, 1920, 1080);
    }

    let running = Arc::new(AtomicBool::new(true));
    {
        let r = Arc::clone(&running);
        ctrlc::set_handler(move || {
            io_bus::release_all_modifiers();
            r.store(false, Ordering::SeqCst);
        })?;
    }

    let (is_once, show_overlay, is_json_log, pipe_name, tcp_addr, allow_control, explicit_token) =
        match command {
            Command::Once { overlay } => (
                true,
                overlay,
                false,
                default_ipc_endpoint(),
                DEFAULT_TCP_ADDR.to_string(),
                false,
                None,
            ),
            Command::Start {
                overlay,
                json_log,
                pipe_name,
                tcp_addr,
                allow_control,
                token,
            } => (
                false,
                overlay,
                json_log,
                pipe_name,
                tcp_addr,
                allow_control,
                token,
            ),
            _ => (
                false,
                false,
                false,
                default_ipc_endpoint(),
                DEFAULT_TCP_ADDR.to_string(),
                false,
                None,
            ),
        };

    let session_token = if is_once {
        None
    } else {
        let tok = match explicit_token {
            Some(t) if !t.is_empty() => t,
            _ => {
                let generated = generate_csprng_token();
                eprintln!("[ai2pcd] session bearer token: {generated}");
                if let Ok(path) = write_user_token_file(&generated) {
                    log::info!("Wrote session bearer token to {}", path.display());
                }
                generated
            }
        };
        Some(tok)
    };

    let memory_store = match MemoryStore::open_default() {
        Ok(m) => Some(Arc::new(m)),
        Err(e) => {
            log::warn!("memory db: {e}");
            None
        }
    };

    let io_bus = match &memory_store {
        Some(m) => Arc::new(IoBus::with_memory(Arc::clone(m))),
        None => Arc::new(IoBus::new()),
    };
    let _safety = SafetyMonitor::start(Arc::clone(&io_bus), Arc::clone(&running));

    let ipc_server = IpcServer::with_security(
        pipe_name,
        Some(tcp_addr),
        SecurityConfig {
            allow_control,
            auth_token: session_token,
        },
    );
    let (crop_tx, crop_rx) = std::sync::mpsc::sync_channel::<CropJob>(16);
    ipc_server.set_crop_sender(crop_tx);
    if !is_once {
        ipc_server.start(Arc::clone(&io_bus));
    }

    log::info!(
        "perception loop up (control={})",
        if allow_control {
            "ENABLED"
        } else {
            "OBSERVE/PLAN/ASSIST"
        }
    );

    #[cfg(target_os = "windows")]
    run_windows_loop(
        running,
        is_once,
        show_overlay,
        is_json_log,
        memory_store,
        io_bus,
        ipc_server,
        crop_rx,
    )?;

    #[cfg(not(target_os = "windows"))]
    {
        let _ = show_overlay;
        run_pal_loop(
            running,
            is_once,
            is_json_log,
            memory_store,
            io_bus,
            ipc_server,
            crop_rx,
        )?;
    }

    Ok(())
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn run_windows_loop(
    running: Arc<AtomicBool>,
    is_once: bool,
    show_overlay: bool,
    is_json_log: bool,
    memory_store: Option<Arc<MemoryStore>>,
    io_bus: Arc<IoBus>,
    ipc_server: IpcServer,
    crop_rx: std::sync::mpsc::Receiver<CropJob>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ai2pc_pal::windows::capture::{
        self, DesktopCapture, DesktopFrame, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
    };
    use ai2pc_pal::windows::compute::D3d11Pipeline;
    use ai2pc_pal::windows::ocr::OcrEngine;
    use ai2pc_pal::windows::os_metadata::OsMetadataProvider;
    use ai2pc_pal::windows::overlay::{DebugOverlay, OverlayTelemetry};

    let _overlay = show_overlay.then(|| DebugOverlay::start(Arc::clone(&running)));
    let os_metadata = OsMetadataProvider::new();
    let injector = ai2pc_pal::windows::PlatformInputInjector;

    let mut capture = DesktopCapture::new()?;
    let mut origin = capture.origin();
    let mut scale_factor = capture.scale_factor();
    log::info!(
        "capture {}x{} origin=({},{}) scale={:.2}x",
        capture.width(),
        capture.height(),
        origin[0],
        origin[1],
        scale_factor
    );

    let (dev, dctx) = match capture.gpu() {
        Some(pair) => pair,
        None => capture::standalone_device()?,
    };
    let mut gpu = D3d11Pipeline::new(&dev, &dctx, capture.width(), capture.height())?;
    let mut gpu_dim = (capture.width(), capture.height());

    let ocr_engine = match OcrEngine::new() {
        Ok(e) => Some(e),
        Err(e) => {
            log::warn!("no ocr: {e}");
            None
        }
    };

    let mut tracker_cache = HwndTrackerCache::new(HWND_TRACKER_CAPACITY);
    let mut carets = CaretTracker::new();
    let epoch = Instant::now();
    let mut frame_count: u64 = 0;
    let mut last_frame = Instant::now();

    let mut fg_hwnd: isize = 0;
    let mut window_title: Option<String> = None;
    let mut apps = os_metadata.running_apps();
    let mut apps_at = Instant::now();

    let mut last_sig: u64 = 0;
    let mut cached_text: Vec<ai2pc_core::TextRegion> = Vec::new();
    let mut cached_ocr = OcrTimings::default();

    while running.load(Ordering::SeqCst) {
        match capture.capture_frame_prefer_vram() {
            Ok(frame) => {
                let (fw, fh, cap_us) = (frame.width(), frame.height(), frame.capture_us());
                let mut cpu_bgra_cache: Option<std::borrow::Cow<'_, [u8]>> = None;

                if frame_count < 10 {
                    if cpu_bgra_cache.is_none() {
                        cpu_bgra_cache = Some(capture.ensure_cpu_bgra(&frame)?);
                    }
                    if let Some(bgra) = cpu_bgra_cache.as_deref() {
                        if bgra.iter().step_by(64).all(|&b| b == 0) {
                            thread::sleep(Duration::from_millis(25));
                            continue;
                        }
                    }
                }
                frame_count += 1;
                let now_us = epoch.elapsed().as_micros() as u64;
                let frame_us = last_frame.elapsed().as_micros().max(1) as u64;
                last_frame = Instant::now();

                if (fw, fh) != gpu_dim {
                    gpu.resize(fw, fh)?;
                    gpu_dim = (fw, fh);
                }

                let t_gpu = Instant::now();
                let gpu_boxes = match &frame {
                    DesktopFrame::Vram { srv, .. } => gpu.execute_vram_srv(srv)?,
                    DesktopFrame::Cpu(f) => gpu.execute_frame(&f.data)?,
                };
                let gpu_us = t_gpu.elapsed().as_micros() as u64;

                let t_hier = Instant::now();
                let boxes = boxes_to_bounding_boxes(&gpu_boxes);
                let hierarchy = build_hierarchy(&boxes);

                let cursor = injector
                    .cursor_pos()
                    .map(|(x, y)| (x - origin[0], y - origin[1]));
                let mouse_down = injector.primary_mouse_down();

                let ictx = InferenceContext {
                    cursor,
                    mouse_down,
                    timestamp_us: now_us,
                    viewport_w: fw,
                    viewport_h: fh,
                };
                let features = infer_visual_states(&gpu_boxes, &hierarchy, &mut carets, &ictx);
                let hier_us = t_hier.elapsed().as_micros() as u64;

                let sig = scene_signature(&gpu_boxes);
                if sig != last_sig || frame_count == 1 {
                    if cpu_bgra_cache.is_none() {
                        cpu_bgra_cache = Some(capture.ensure_cpu_bgra(&frame)?);
                    }
                    let bgra = cpu_bgra_cache.as_deref().unwrap_or(&[]);
                    let (regs, tm) = match &ocr_engine {
                        Some(o) => {
                            match TextRecognizer::recognize_full_frame(o, bgra, fw, fh, &boxes) {
                                Ok(pair) => pair,
                                Err(e) => {
                                    log::debug!("full ocr failed: {e}");
                                    TextRecognizer::extract_all(o, bgra, fw, fh, &boxes, 16)
                                }
                            }
                        }
                        None => (Vec::new(), OcrTimings::default()),
                    };
                    cached_text = regs;
                    cached_ocr = tm;
                    last_sig = sig;
                }

                let (hwnd_key, title_now) = os_metadata.foreground_window();
                let hwnd_switched = hwnd_key != fg_hwnd;
                if hwnd_switched {
                    fg_hwnd = hwnd_key;
                    window_title = title_now;
                }
                if apps_at.elapsed() > Duration::from_millis(500) {
                    apps = os_metadata.running_apps();
                    apps_at = Instant::now();
                }

                let t_sg = Instant::now();
                let mut graph = build_scene_graph_v2(
                    &hierarchy,
                    &cached_text,
                    &features,
                    fw,
                    fh,
                    origin,
                    scale_factor,
                    frame_count,
                    window_title.clone(),
                );
                os_metadata.enrich_taskbar(&mut graph, &apps);
                os_metadata.enrich_scene_graph(&mut graph);
                // ponytail: color/memory enrichment still reads CPU BGRA lazily once per frame;
                // move swatch sampling onto GPU descriptors later to drop readback on static frames.
                if cpu_bgra_cache.is_none() {
                    cpu_bgra_cache = Some(capture.ensure_cpu_bgra(&frame)?);
                }
                let bgra = cpu_bgra_cache.as_deref().unwrap_or(&[]);
                ai2pc_protocol::scene::enrich_scene_graph_colors(&mut graph, bgra, fw, fh);
                if let Some(mem) = &memory_store {
                    let app = window_title.clone().unwrap_or_else(|| "*".into());
                    ai2pcd::memory::enrich_scene_graph_memory(&mut graph, bgra, fw, fh, &app, mem);
                }
                attach_taint(&mut graph);
                let sg_us = t_sg.elapsed().as_micros() as u64;

                drain_crop_jobs(&crop_rx, &mut capture, cpu_bgra_cache.as_deref());

                #[cfg(feature = "debug-dump")]
                if is_once {
                    let dumped = ai2pc_pal::CapturedFrame {
                        width: fw,
                        height: fh,
                        data: bgra.to_vec(),
                        capture_us: cap_us,
                    };
                    dump::frame(&dumped, "debug_frame.png");
                    dump::boxes(&dumped, &boxes, "debug_boxes.png");
                }
                if is_once {
                    print_tree(&hierarchy);
                    print_scene_graph(&graph);
                    if let Ok(js) = serde_json::to_string_pretty(&graph) {
                        println!("{js}");
                    }
                }

                let node_count = count_nodes(&graph.root);
                let state_tracker = tracker_cache.get_or_insert(hwnd_key);
                let out = state_tracker.process_frame(graph);

                if let Some(cur) = state_tracker.current_scene() {
                    io_bus.update_scene(cur.clone());
                    ipc_server.update_latest_snapshot(cur.clone());
                }

                let (diff_bytes, muts) = if hwnd_switched {
                    if let Some(cur) = state_tracker.current_scene() {
                        ipc_server.broadcast(IpcMessage::Snapshot(cur.clone()));
                    }
                    (0, 0)
                } else {
                    match &out {
                        FrameOutput::Snapshot(g) => {
                            ipc_server.broadcast(IpcMessage::Snapshot(g.clone()));
                            (0, 0)
                        }
                        FrameOutput::Diff(d) => {
                            let m_count = d.mutations.len();
                            io_bus.record_diff_deltas(m_count as u32);
                            ipc_server.broadcast(IpcMessage::Diff(d.clone()));
                            (0, m_count)
                        }
                        FrameOutput::Unchanged { seq, timestamp_us } => {
                            ipc_server.broadcast(IpcMessage::Heartbeat {
                                seq: *seq,
                                timestamp_us: *timestamp_us,
                            });
                            (0, 0)
                        }
                    }
                };

                let total_us = cap_us + gpu_us + hier_us + cached_ocr.total_us + sg_us;
                let fps = 1_000_000.0 / frame_us as f32;
                let stopped = io_bus.is_emergency_stopped();

                if show_overlay {
                    if let Some(cur) = state_tracker.current_scene() {
                        DebugOverlay::update_scene(cur);
                    }
                    DebugOverlay::update_telemetry(OverlayTelemetry {
                        seq: frame_count,
                        fps,
                        total_us,
                        dxgi_us: cap_us,
                        bil_us: gpu_us,
                        ccl_us: 0,
                        ocr_us: cached_ocr.total_us,
                        sg_us: sg_us + hier_us,
                        node_count,
                        diff_bytes,
                        diff_mutations: muts,
                        active_window: window_title.clone().unwrap_or_default(),
                        safety_status: if stopped { "STOPPED" } else { "ARMED" }.into(),
                        viewport_w: fw,
                        viewport_h: fh,
                    });
                }

                if is_json_log {
                    println!(
                        r#"{{"frame":{frame_count},"capture_us":{cap_us},"gpu_us":{gpu_us},"ocr_us":{},"sg_us":{sg_us},"nodes":{node_count},"mutations":{muts},"total_us":{total_us},"fps":{fps:.1}}}"#,
                        cached_ocr.total_us
                    );
                } else if frame_count.is_multiple_of(60) || is_once {
                    log::info!(
                        "#{frame_count} {fps:.0}fps cap={cap_us}us gpu={gpu_us}us ocr={}us sg={sg_us}us nodes={node_count} mut={muts}",
                        cached_ocr.total_us
                    );
                }

                if is_once {
                    break;
                }
            }

            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                drain_crop_jobs(&crop_rx, &mut capture, None);
                if !is_once {
                    ipc_server.broadcast(IpcMessage::Heartbeat {
                        seq: frame_count,
                        timestamp_us: epoch.elapsed().as_micros() as u64,
                    });
                }
            }

            Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                log::warn!("access lost, reacquiring");
                thread::sleep(Duration::from_millis(500));
                capture = DesktopCapture::new()?;
                origin = capture.origin();
                scale_factor = capture.scale_factor();
                let (d, c) = match capture.gpu() {
                    Some(p) => p,
                    None => capture::standalone_device()?,
                };
                gpu = D3d11Pipeline::new(&d, &c, capture.width(), capture.height())?;
                gpu_dim = (capture.width(), capture.height());
                tracker_cache.reset_all();
            }

            Err(e) => {
                log::error!("capture: {e}");
                return Err(e.into());
            }
        }
    }

    log::info!("stopped after {frame_count} frames");
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn run_pal_loop(
    running: Arc<AtomicBool>,
    is_once: bool,
    is_json_log: bool,
    memory_store: Option<Arc<MemoryStore>>,
    io_bus: Arc<IoBus>,
    ipc_server: IpcServer,
    crop_rx: std::sync::mpsc::Receiver<CropJob>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ai2pc_pal::platform::{
        PlatformAccessibility, PlatformCapture, PlatformCompute, PlatformOcr,
    };
    use ai2pc_pal::ComputeBackend;

    let mut capture = PlatformCapture::new()?;
    let origin = capture.origin();
    let scale_factor = capture.scale_factor();
    let mut compute = PlatformCompute::new(capture.width(), capture.height());
    let mut compute_dim = (capture.width(), capture.height());
    let ocr = PlatformOcr::new().ok();
    let a11y = PlatformAccessibility::new();
    let injector = ai2pc_pal::platform::new_input_injector();

    let mut tracker_cache = HwndTrackerCache::new(HWND_TRACKER_CAPACITY);
    let mut carets = CaretTracker::new();
    let epoch = Instant::now();
    let mut frame_count: u64 = 0;
    let mut last_frame = Instant::now();
    let mut fg_id: isize = 0;
    let mut window_title: Option<String> = None;

    while running.load(Ordering::SeqCst) {
        match capture.capture_bgra() {
            Ok(frame) => {
                frame_count += 1;
                let (fw, fh, cap_us) = (frame.width, frame.height, frame.capture_us);
                let now_us = epoch.elapsed().as_micros() as u64;
                let frame_us = last_frame.elapsed().as_micros().max(1) as u64;
                last_frame = Instant::now();

                if (fw, fh) != compute_dim {
                    compute.resize(fw, fh)?;
                    compute_dim = (fw, fh);
                }

                let t_comp = Instant::now();
                let gpu_boxes = compute.execute_frame(&frame.data)?;
                let gpu_us = t_comp.elapsed().as_micros() as u64;

                let boxes = boxes_to_bounding_boxes(&gpu_boxes);
                let hierarchy = build_hierarchy(&boxes);
                let ictx = InferenceContext {
                    cursor: injector.cursor_pos(),
                    mouse_down: injector.primary_mouse_down(),
                    timestamp_us: now_us,
                    viewport_w: fw,
                    viewport_h: fh,
                };
                let features = infer_visual_states(&gpu_boxes, &hierarchy, &mut carets, &ictx);

                let (cached_text, cached_ocr) = match &ocr {
                    Some(o) => o
                        .recognize_full_frame(&frame.data, fw, fh, &boxes)
                        .unwrap_or_else(|_| (Vec::new(), OcrTimings::default())),
                    None => (Vec::new(), OcrTimings::default()),
                };

                let (win_id, title_now) = a11y.foreground_window();
                let win_switched = win_id != fg_id;
                if win_switched {
                    fg_id = win_id;
                    window_title = title_now;
                }

                let mut graph = build_scene_graph_v2(
                    &hierarchy,
                    &cached_text,
                    &features,
                    fw,
                    fh,
                    origin,
                    scale_factor,
                    frame_count,
                    window_title.clone(),
                );
                a11y.enrich_scene_graph(&mut graph);
                ai2pc_protocol::scene::enrich_scene_graph_colors(&mut graph, &frame.data, fw, fh);
                if let Some(mem) = &memory_store {
                    let app = window_title.clone().unwrap_or_else(|| "*".into());
                    ai2pcd::memory::enrich_scene_graph_memory(
                        &mut graph,
                        &frame.data,
                        fw,
                        fh,
                        &app,
                        mem,
                    );
                }
                attach_taint(&mut graph);

                drain_crop_jobs(&crop_rx, &mut capture, Some(&frame.data));

                if is_once {
                    print_tree(&hierarchy);
                    print_scene_graph(&graph);
                    if let Ok(js) = serde_json::to_string_pretty(&graph) {
                        println!("{js}");
                    }
                }

                let node_count = count_nodes(&graph.root);
                let state_tracker = tracker_cache.get_or_insert(win_id);
                let out = state_tracker.process_frame(graph);

                if let Some(cur) = state_tracker.current_scene() {
                    io_bus.update_scene(cur.clone());
                    ipc_server.update_latest_snapshot(cur.clone());
                }

                let muts = if win_switched {
                    if let Some(cur) = state_tracker.current_scene() {
                        ipc_server.broadcast(IpcMessage::Snapshot(cur.clone()));
                    }
                    0
                } else {
                    match &out {
                        FrameOutput::Snapshot(g) => {
                            ipc_server.broadcast(IpcMessage::Snapshot(g.clone()));
                            0
                        }
                        FrameOutput::Diff(d) => {
                            let m_count = d.mutations.len();
                            io_bus.record_diff_deltas(m_count as u32);
                            ipc_server.broadcast(IpcMessage::Diff(d.clone()));
                            m_count
                        }
                        FrameOutput::Unchanged { seq, timestamp_us } => {
                            ipc_server.broadcast(IpcMessage::Heartbeat {
                                seq: *seq,
                                timestamp_us: *timestamp_us,
                            });
                            0
                        }
                    }
                };

                let fps = 1_000_000.0 / frame_us as f32;
                if is_json_log {
                    println!(
                        r#"{{"frame":{frame_count},"capture_us":{cap_us},"gpu_us":{gpu_us},"ocr_us":{},"nodes":{node_count},"mutations":{muts},"fps":{fps:.1}}}"#,
                        cached_ocr.total_us
                    );
                } else if frame_count.is_multiple_of(60) || is_once {
                    log::info!(
                        "#{frame_count} {fps:.0}fps cap={cap_us}us cpu={gpu_us}us nodes={node_count} mut={muts}"
                    );
                }

                if is_once {
                    break;
                }
                thread::sleep(Duration::from_millis(33));
            }
            Err(e) if e.is_wait_timeout() => {
                drain_crop_jobs(&crop_rx, &mut capture, None);
                thread::sleep(Duration::from_millis(16));
            }
            Err(e) => {
                log::error!("capture: {e}");
                return Err(e.into());
            }
        }
    }

    log::info!("stopped after {frame_count} frames");
    Ok(())
}

#[allow(dead_code)]
fn scene_signature(gpu_boxes: &[ai2pc_core::GpuBoxDesc]) -> u64 {
    gpu_boxes.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ b.dhash
            ^ ((b.x1 as u64) << 48 | (b.y1 as u64) << 32 | (b.x2 as u64) << 16 | (b.y2 as u64)))
            .wrapping_mul(0x100000001b3)
    })
}

fn drain_crop_jobs<C: ScreenCapture>(
    rx: &std::sync::mpsc::Receiver<CropJob>,
    capture: &mut C,
    last_cpu: Option<&[u8]>,
) {
    while let Ok(job) = rx.try_recv() {
        let res = capture
            .crop_region(job.local_rect, last_cpu)
            .map(|(w, h, mut px, zero_copy)| {
                if job.format == ai2pc_protocol::ipc::CropFormat::Rgba8 {
                    for chunk in px.as_chunks_mut::<4>().0 {
                        chunk.swap(0, 2);
                    }
                }
                (w, h, px, zero_copy)
            })
            .map_err(|e| format!("ERR_CROP_FAILED: {e}"));
        let _ = job.reply.try_send(res);
    }
}

fn count_nodes(n: &ai2pc_protocol::SceneNode) -> usize {
    1 + n.children.iter().map(count_nodes).sum::<usize>()
}

#[cfg(feature = "debug-dump")]
mod dump {
    use ai2pc_core::BoundingBox;
    use ai2pc_pal::CapturedFrame;

    fn rgba(f: &CapturedFrame) -> Vec<u8> {
        f.data
            .chunks_exact(4)
            .flat_map(|p| [p[2], p[1], p[0], 255])
            .collect()
    }

    pub fn frame(f: &CapturedFrame, path: &str) {
        if let Some(img) = image::RgbaImage::from_raw(f.width, f.height, rgba(f)) {
            let _ = img.save(path);
        }
    }

    pub fn boxes(f: &CapturedFrame, bs: &[BoundingBox], path: &str) {
        let mut px = rgba(f);
        let (w, h) = (f.width as usize, f.height as usize);
        for b in bs {
            let (x0, y0) = (b.x as usize, b.y as usize);
            let x1 = (b.right() as usize).min(w - 1);
            let y1 = (b.bottom() as usize).min(h - 1);
            for x in x0..=x1 {
                for y in [y0, y1] {
                    px[(y * w + x) * 4..(y * w + x) * 4 + 4].copy_from_slice(&[0, 255, 128, 255]);
                }
            }
            for y in y0..=y1 {
                for x in [x0, x1] {
                    px[(y * w + x) * 4..(y * w + x) * 4 + 4].copy_from_slice(&[0, 255, 128, 255]);
                }
            }
        }
        if let Some(img) = image::RgbaImage::from_raw(f.width, f.height, px) {
            let _ = img.save(path);
        }
    }
}
