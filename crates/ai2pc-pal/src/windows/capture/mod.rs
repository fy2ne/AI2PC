//! DXGI Output Duplication — zero-copy desktop frame capture.
//!
//! # Why this exists
//!
//! Every other approach to desktop capture on Windows involves a painful tradeoff:
//!
//! - **GDI `BitBlt`**: works everywhere, but forces a full GPU→CPU readback on
//!   every call. At 1080p that's ~8 MB per frame through the PCI-e bus.
//! - **`PrintWindow` / `WM_PRINT`**: cooperative capture that misses overlays,
//!   hardware planes, and any window that doesn't handle the message correctly.
//! - **Windows.Graphics.Capture (WGC)**: modern and high-level, but adds a
//!   yellow border in older builds, requires a UWP-style activation flow, and
//!   yields `IDirect3DSurface` (WinRT) instead of raw `ID3D11Texture2D`.
//!
//! `IDXGIOutputDuplication` sidesteps all of this. The compositor hands us a
//! direct reference to the **shared VRAM surface** it just composited — no copy,
//! no readback, no driver round-trip. We only touch CPU memory when we
//! deliberately stage a frame for pixel inspection (e.g. OCR ROIs in V7).
//!
//! # Lifecycle
//!
//! ```text
//! DxgiCapture::new()
//!     └─ D3D11CreateDevice          (hardware adapter, no debug layer in prod)
//!     └─ IDXGIDevice::GetAdapter    (walk COM chain to reach DXGI)
//!     └─ IDXGIAdapter::EnumOutputs  (output 0 = primary monitor)
//!     └─ IDXGIOutput1::DuplicateOutput   (acquire the shared surface stream)
//!     └─ CreateTexture2D(STAGING)   (pre-allocate the CPU-readable buffer)
//!
//! loop {
//!     capture_frame()
//!         └─ AcquireNextFrame   → shared VRAM texture (≤ 16 ms on 60 Hz)
//!         └─ CopyResource       → stage into our CPU-readable texture
//!         └─ ReleaseFrame       → compositor can reclaim the surface immediately
//!         └─ Map / read / Unmap → BGRA8 pixel bytes into Vec<u8>
//! }
//! ```
//!
//! The staging texture is allocated once in `new()` and reused across every
//! frame. Allocating a 4K staging texture per frame would cost ~32 MB of VRAM
//! churn per second and trigger the driver's allocator on every iteration.

use std::borrow::Cow;
use std::time::Instant;

use windows::{
    core::{Interface, Result, HRESULT},
    Win32::{
        Foundation::{HMODULE, POINT},
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_SRV_DIMENSION_TEXTURE2D},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource,
                ID3D11ShaderResourceView, ID3D11Texture2D, D3D11_BIND_FLAG,
                D3D11_BIND_SHADER_RESOURCE, D3D11_BOX, D3D11_CPU_ACCESS_READ,
                D3D11_CREATE_DEVICE_FLAG, D3D11_MAP_READ, D3D11_RESOURCE_MISC_FLAG,
                D3D11_SDK_VERSION, D3D11_SHADER_RESOURCE_VIEW_DESC,
                D3D11_SHADER_RESOURCE_VIEW_DESC_0, D3D11_TEX2D_SRV, D3D11_TEXTURE2D_DESC,
                D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
            },
            Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC},
            Dxgi::{
                IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
                DXGI_OUTDUPL_FRAME_INFO,
            },
            Gdi::{
                BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC,
                MonitorFromPoint, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
                DIB_RGB_COLORS, HMONITOR, MONITOR_DEFAULTTOPRIMARY, SRCCOPY,
            },
        },
        System::StationsAndDesktops::{
            CloseDesktop, CloseWindowStation, OpenDesktopW, OpenWindowStationW,
            SetProcessWindowStation, SetThreadDesktop, DESKTOP_CONTROL_FLAGS,
        },
        UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI},
        UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN},
    },
};

// ── Sentinel HRESULTs ─────────────────────────────────────────────────────────
//
// These are not errors in the traditional sense — they are protocol signals
// from the duplication API that callers must handle explicitly.

/// The desktop surface has not changed since the last `AcquireNextFrame` call.
/// The correct response is a short sleep and a retry, not a crash.
pub const DXGI_ERROR_WAIT_TIMEOUT: HRESULT = HRESULT(0x887A0027_u32 as i32);

/// The GPU device was reset, or the session moved to a different desktop
/// (e.g. UAC prompt, lock screen, fast-user-switch). The `IDXGIOutputDuplication`
/// handle is now invalid and must be recreated from scratch.
pub const DXGI_ERROR_ACCESS_LOST: HRESULT = HRESULT(0x887A0026_u32 as i32);

// ── Public types ──────────────────────────────────────────────────────────────

/// A single desktop frame captured from the GPU compositor.
///
/// Pixel layout is **BGRA8, row-major** — exactly what DXGI gives us.
/// Callers that need RGB or RGBA must swap channels themselves; we deliberately
/// avoid paying that cost here since most pipeline stages (shaders, OCR) can
/// consume BGRA directly.
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,

    /// Raw pixel bytes: `width * height * 4` bytes, B-G-R-A order.
    pub data: Vec<u8>,

    /// Wall-clock time from `AcquireNextFrame` to `Unmap`, in microseconds.
    /// This is the metric the V2 benchmark tracks.
    pub capture_us: u64,
}

/// An active DXGI desktop duplication session.
///
/// Holds the D3D11 device, the output duplication handle, and a pre-allocated
/// staging texture. All three must stay alive for the lifetime of the session —
/// dropping any one of them invalidates the others.
///
/// Thread-safety: `IDXGIOutputDuplication` is single-threaded by design.
/// Keep one `DxgiCapture` per thread and rotate captures if parallelism is needed.
#[allow(dead_code)] // device/adapter_name used from V3 onward
pub struct DxgiCapture {
    /// The D3D11 device we created. Kept alive so the DXGI chain doesn't drop.
    device: ID3D11Device,
    /// Immediate context for `CopyResource` and `Map` / `Unmap` calls.
    context: ID3D11DeviceContext,
    /// The live duplication handle. Invalidated on `DXGI_ERROR_ACCESS_LOST`.
    duplication: IDXGIOutputDuplication,
    /// CPU-readable staging texture. Same dimensions as the desktop.
    /// Allocated once; reused across all frames to avoid per-frame VRAM churn.
    staging: ID3D11Texture2D,
    /// GPU-resident copy of the latest DXGI surface so `ReleaseFrame()` returns
    /// promptly while `pass0` samples directly from VRAM with zero CPU upload.
    gpu_tex: ID3D11Texture2D,
    gpu_srv: ID3D11ShaderResourceView,
    /// Small reusable staging texture for `CopySubresourceRegion` dirty crops.
    crop_staging: Option<(u32, u32, ID3D11Texture2D)>,
    has_staging_copy: bool,
    width: u32,
    height: u32,
    origin: [i32; 2],
    scale_factor: f32,
    adapter_name: String,
}

fn monitor_scale_factor(hmon: HMONITOR) -> f32 {
    if hmon.is_invalid() {
        return 1.0;
    }
    let mut dpi_x: u32 = 96;
    let mut dpi_y: u32 = 96;
    let ok = unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_ok() };
    if ok && dpi_x > 0 {
        let scale = dpi_x as f32 / 96.0;
        if scale.is_finite() && scale > 0.0 {
            return scale;
        }
    }
    1.0
}

impl DxgiCapture {
    /// Open a duplication session on the primary monitor (output index 0).
    ///
    /// # Errors
    ///
    /// - `E_ACCESSDENIED` (0x80070005): the calling process is not on the
    ///   interactive desktop (e.g. running inside a Windows service or a
    ///   non-interactive PowerShell job). Run from an interactive session.
    /// - `DXGI_ERROR_NOT_CURRENTLY_AVAILABLE`: another process holds exclusive
    ///   ownership of the duplication API (rare; usually clears on retry).
    pub fn new() -> Result<Self> {
        unsafe {
            // ── D3D11 device ──────────────────────────────────────────────────
            //
            // We ask for a plain hardware device with no special flags.
            // The debug layer (D3D11_CREATE_DEVICE_DEBUG) is intentionally
            // omitted in this path — it adds ~40 ms of startup overhead and
            // changes the threading model in ways that can mask real issues.
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;

            D3D11CreateDevice(
                None, // adapter: None → use DXGI default
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(), // software rasteriser: not needed
                D3D11_CREATE_DEVICE_FLAG(0),
                None, // feature levels: let the driver pick
                D3D11_SDK_VERSION,
                Some(&mut device),
                None, // feature level out: we don't care
                Some(&mut context),
            )?;

            let device = device.unwrap();
            let context = context.unwrap();

            // ── Walk the DXGI adapter chain ───────────────────────────────────
            //
            // D3D11 and DXGI share the same underlying adapter object but expose
            // it through different COM interfaces. We QI from ID3D11Device to
            // IDXGIDevice and then climb to IDXGIAdapter. This ensures we're
            // duplicating the same GPU that our D3D device lives on — important
            // on multi-GPU systems where the iGPU may own the display outputs
            // while the dGPU handles compute.
            let dxgi_device: IDXGIDevice = device.cast()?;
            let adapter = dxgi_device.GetAdapter()?;

            let adapter_desc = adapter.GetDesc()?;
            let adapter_name = String::from_utf16_lossy(&adapter_desc.Description)
                .trim_end_matches('\0')
                .to_owned();

            // Output 0 is the primary monitor. Multi-monitor support (enumerating
            // all outputs and spawning one DxgiCapture per output) is deferred
            // to a later version when the scene graph needs to represent multiple
            // display spaces.
            let output = adapter.EnumOutputs(0)?;
            let output_desc = output.GetDesc()?;

            // DesktopCoordinates is in virtual-desktop space (DPI-unaware pixels).
            // For DPI-aware capture we would need IDXGIOutput6::GetDesc1, but
            // the staging texture dimensions must match the actual surface size,
            // which is always in physical pixels — so this is correct as-is.
            let rc = output_desc.DesktopCoordinates;
            let width = (rc.right - rc.left) as u32;
            let height = (rc.bottom - rc.top) as u32;
            let origin = [rc.left, rc.top];
            let scale_factor = monitor_scale_factor(output_desc.Monitor);

            // ── Acquire IDXGIOutputDuplication ────────────────────────────────
            //
            // This call fails with E_ACCESSDENIED if the process is not on the
            // interactive desktop. There is no workaround — it's an intentional
            // security boundary (prevents background services from screen-scraping
            // without the user's session context).
            let output1: IDXGIOutput1 = output.cast()?;
            let duplication = output1.DuplicateOutput(&device)?;

            // ── Pre-allocate the staging texture ──────────────────────────────
            //
            // D3D11_USAGE_STAGING with D3D11_CPU_ACCESS_READ is the only texture
            // configuration that supports Map(READ). It cannot be bound to the
            // pipeline (BindFlags must be 0), which is fine — we only use it as
            // a DMA target for CopyResource.
            //
            // windows-0.61: BindFlags / CPUAccessFlags / MiscFlags are raw u32
            // in the struct, so we unwrap the newtypes and cast from i32.
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: D3D11_BIND_FLAG(0).0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: D3D11_RESOURCE_MISC_FLAG(0).0 as u32,
            };
            let mut staging: Option<ID3D11Texture2D> = None;
            device.CreateTexture2D(&staging_desc, None, Some(&mut staging))?;
            let staging = staging.unwrap();

            let gpu_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut gpu_tex: Option<ID3D11Texture2D> = None;
            device.CreateTexture2D(&gpu_desc, None, Some(&mut gpu_tex))?;
            let gpu_tex = gpu_tex.unwrap();

            let srv_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                ViewDimension: D3D_SRV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_SRV {
                        MostDetailedMip: 0,
                        MipLevels: 1,
                    },
                },
            };
            let mut gpu_srv: Option<ID3D11ShaderResourceView> = None;
            device.CreateShaderResourceView(&gpu_tex, Some(&srv_desc), Some(&mut gpu_srv))?;
            let gpu_srv = gpu_srv.unwrap();

            log::info!("GPU adapter   : {}", adapter_name);
            log::info!("Output 0      : {}×{}  BGRA8", width, height);

            Ok(Self {
                device,
                context,
                duplication,
                staging,
                gpu_tex,
                gpu_srv,
                crop_staging: None,
                has_staging_copy: false,
                width,
                height,
                origin,
                scale_factor,
                adapter_name,
            })
        }
    }

    /// Returns the GPU adapter name (e.g. "NVIDIA GeForce RTX 4080").
    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    /// Width of the captured display in physical pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Height of the captured display in physical pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Virtual-desktop origin `(origin_x, origin_y)` of the captured monitor.
    pub fn origin(&self) -> [i32; 2] {
        self.origin
    }

    /// Effective DPI scale factor of the captured monitor (`1.0` = 96 DPI).
    pub fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    /// Capture the next changed desktop frame.
    ///
    /// Blocks up to **150 ms** per attempt (8 attempts max) waiting for the
    /// compositor to signal a new frame.
    /// If the desktop hasn't changed within that window the call returns
    /// `Err(e)` where `e.code() == DXGI_ERROR_WAIT_TIMEOUT`. This is not a
    /// failure — callers should sleep briefly and retry.
    ///
    /// # Frame ownership and timing
    ///
    /// The order of operations here is deliberate:
    ///
    /// 1. `AcquireNextFrame` — compositor hands us a reference to its surface.
    /// 2. `CopyResource` — GPU copies it into our staging texture. Still on
    ///    the GPU timeline; returns immediately (async).
    /// 3. `ReleaseFrame` — we release the compositor's surface *before*
    ///    calling `Map`. This minimises the window where
    ///    the compositor is blocked waiting for us.
    /// 4. `Map` — stalls the CPU until the CopyResource GPU command
    ///    has fully executed. Only then do we read pixels.
    /// 5. `Unmap` — signals the driver that we're done with the
    ///    CPU-visible mapping.
    pub fn capture_frame(&mut self) -> Result<CapturedFrame> {
        let t0 = Instant::now();

        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            self.duplication
                .AcquireNextFrame(33, &mut frame_info, &mut resource)?;
            let resource = match resource {
                Some(r) => r,
                None => {
                    let _ = self.duplication.ReleaseFrame();
                    return Err(windows::core::Error::new(
                        DXGI_ERROR_WAIT_TIMEOUT,
                        "no surface",
                    ));
                }
            };
            let frame_tex: ID3D11Texture2D = resource.cast()?;

            // Upcast to ID3D11Resource for CopyResource / Map — both sides of
            // the copy must be the same interface type.
            let dst: ID3D11Resource = self.staging.cast()?;
            let src: ID3D11Resource = frame_tex.cast()?;

            self.context.CopyResource(&dst, &src);
            self.duplication.ReleaseFrame()?;

            // Map stalls until the GPU-side CopyResource completes.
            let mut mapped = Default::default();
            self.context
                .Map(&dst, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;

            // GPU row pitch includes alignment padding to a power-of-two stride.
            // We strip that padding here so callers get a tightly-packed buffer.
            let pitch = mapped.RowPitch as usize;
            let w = self.width as usize;
            let h = self.height as usize;
            let mut data = vec![0u8; w * h * 4];

            let src_ptr = std::slice::from_raw_parts(mapped.pData as *const u8, pitch * h);
            for row in 0..h {
                data[row * w * 4..(row + 1) * w * 4]
                    .copy_from_slice(&src_ptr[row * pitch..row * pitch + w * 4]);
            }

            self.context.Unmap(&dst, 0);
            self.has_staging_copy = true;

            Ok(CapturedFrame {
                width: self.width,
                height: self.height,
                data,
                capture_us: t0.elapsed().as_micros() as u64,
            })
        }
    }

    /// Capture the next frame strictly inside VRAM (`gpu_tex`) and release DXGI immediately.
    /// Call `readback_last_frame` only when CPU stages (OCR/color/memory) need pixel bytes.
    pub fn capture_frame_vram(&mut self) -> Result<(u32, u32, ID3D11ShaderResourceView, u64)> {
        let t0 = Instant::now();
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            self.duplication
                .AcquireNextFrame(33, &mut frame_info, &mut resource)?;
            let resource = match resource {
                Some(r) => r,
                None => {
                    let _ = self.duplication.ReleaseFrame();
                    return Err(windows::core::Error::new(
                        DXGI_ERROR_WAIT_TIMEOUT,
                        "no surface",
                    ));
                }
            };
            let frame_tex: ID3D11Texture2D = resource.cast()?;
            let dst: ID3D11Resource = self.gpu_tex.cast()?;
            let src: ID3D11Resource = frame_tex.cast()?;
            self.context.CopyResource(&dst, &src);
            self.duplication.ReleaseFrame()?;
            self.has_staging_copy = false;
            Ok((
                self.width,
                self.height,
                self.gpu_srv.clone(),
                t0.elapsed().as_micros() as u64,
            ))
        }
    }

    /// Lazily stage `gpu_tex` to CPU RAM and return tightly packed BGRA8 pixels.
    pub fn readback_last_frame(&mut self) -> Result<Vec<u8>> {
        unsafe {
            let dst: ID3D11Resource = self.staging.cast()?;
            if !self.has_staging_copy {
                let src: ID3D11Resource = self.gpu_tex.cast()?;
                self.context.CopyResource(&dst, &src);
                self.has_staging_copy = true;
            }
            let mut mapped = Default::default();
            self.context
                .Map(&dst, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let pitch = mapped.RowPitch as usize;
            let w = self.width as usize;
            let h = self.height as usize;
            let mut data = vec![0u8; w * h * 4];
            let src_ptr = std::slice::from_raw_parts(mapped.pData as *const u8, pitch * h);
            for row in 0..h {
                data[row * w * 4..(row + 1) * w * 4]
                    .copy_from_slice(&src_ptr[row * pitch..row * pitch + w * 4]);
            }
            self.context.Unmap(&dst, 0);
            Ok(data)
        }
    }

    /// Zero-copy dirty-crop readback from `gpu_tex` via `CopySubresourceRegion`.
    /// Only the requested `[x1, y1, x2, y2]` region crosses PCI-e — never the full desktop.
    pub fn crop_region(&mut self, rect: [u32; 4]) -> Result<(u32, u32, Vec<u8>)> {
        let [x1, y1, x2, y2] = rect;
        let cw = x2.saturating_sub(x1).min(self.width.saturating_sub(x1));
        let ch = y2.saturating_sub(y1).min(self.height.saturating_sub(y1));
        if cw == 0 || ch == 0 {
            return Ok((0, 0, Vec::new()));
        }

        unsafe {
            let need_realloc = match &self.crop_staging {
                Some((sw, sh, _)) => *sw < cw || *sh < ch,
                None => true,
            };
            if need_realloc {
                let alloc_w = cw.next_power_of_two().min(self.width).max(cw);
                let alloc_h = ch.next_power_of_two().min(self.height).max(ch);
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: alloc_w,
                    Height: alloc_h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                self.device.CreateTexture2D(&desc, None, Some(&mut tex))?;
                self.crop_staging = Some((alloc_w, alloc_h, tex.unwrap()));
            }

            let (_, _, ref crop_tex) = self.crop_staging.as_ref().unwrap();
            let dst: ID3D11Resource = crop_tex.cast()?;
            let src: ID3D11Resource = self.gpu_tex.cast()?;
            let src_box = D3D11_BOX {
                left: x1,
                top: y1,
                front: 0,
                right: x1 + cw,
                bottom: y1 + ch,
                back: 1,
            };
            self.context
                .CopySubresourceRegion(&dst, 0, 0, 0, 0, &src, 0, Some(&src_box));

            let mut mapped = Default::default();
            self.context
                .Map(&dst, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let pitch = mapped.RowPitch as usize;
            let row_bytes = cw as usize * 4;
            let mut out = vec![0u8; row_bytes * ch as usize];
            let src_ptr =
                std::slice::from_raw_parts(mapped.pData as *const u8, pitch * ch as usize);
            for row in 0..ch as usize {
                out[row * row_bytes..(row + 1) * row_bytes]
                    .copy_from_slice(&src_ptr[row * pitch..row * pitch + row_bytes]);
            }
            self.context.Unmap(&dst, 0);
            Ok((cw, ch, out))
        }
    }
}

/// Direct GDI BitBlt capture into a BGRA8 pixel buffer.
fn capture_gdi_direct(width: u32, height: u32) -> Result<CapturedFrame> {
    let t0 = Instant::now();
    unsafe {
        let hdc_screen = GetDC(None);
        if hdc_screen.is_invalid() {
            return Err(windows::core::Error::from_win32());
        }

        let hdc_mem = CreateCompatibleDC(Some(hdc_screen));
        if hdc_mem.is_invalid() {
            let _ = ReleaseDC(None, hdc_screen);
            return Err(windows::core::Error::from_win32());
        }

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let hbm = CreateDIBSection(Some(hdc_screen), &bmi, DIB_RGB_COLORS, &mut bits, None, 0)?;

        let old_bm = SelectObject(hdc_mem, hbm.into());

        let blt_res = BitBlt(
            hdc_mem,
            0,
            0,
            width as i32,
            height as i32,
            Some(hdc_screen),
            0,
            0,
            SRCCOPY,
        );

        let byte_count = (width * height * 4) as usize;
        let mut data = vec![0u8; byte_count];
        if blt_res.is_ok() && !bits.is_null() {
            std::ptr::copy_nonoverlapping(bits as *const u8, data.as_mut_ptr(), byte_count);
        }

        let _ = SelectObject(hdc_mem, old_bm);
        let _ = DeleteObject(hbm.into());
        let _ = DeleteDC(hdc_mem);
        let _ = ReleaseDC(None, hdc_screen);

        blt_res?;

        Ok(CapturedFrame {
            width,
            height,
            data,
            capture_us: t0.elapsed().as_micros() as u64,
        })
    }
}

/// Win32 GDI BitBlt fallback capture session.
/// Runs inside a dedicated worker thread attached cleanly to `WinSta0\Default`.
pub struct GdiCapture {
    width: u32,
    height: u32,
    origin: [i32; 2],
    scale_factor: f32,
    req_tx: std::sync::mpsc::SyncSender<()>,
    res_rx: std::sync::mpsc::Receiver<Result<CapturedFrame>>,
}

impl GdiCapture {
    pub fn new() -> Result<Self> {
        let width = unsafe { GetSystemMetrics(SM_CXSCREEN) as u32 };
        let height = unsafe { GetSystemMetrics(SM_CYSCREEN) as u32 };
        let hmon = unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
        let scale_factor = monitor_scale_factor(hmon);

        let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (res_tx, res_rx) = std::sync::mpsc::sync_channel::<Result<CapturedFrame>>(1);

        let w = width;
        let h = height;

        std::thread::Builder::new()
            .name("ai2pc-gdi-capture".into())
            .spawn(move || {
                attach_interactive_desktop();

                while let Ok(()) = req_rx.recv() {
                    let frame_res = capture_gdi_direct(w, h);
                    if res_tx.send(frame_res).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| windows::core::Error::new(windows::core::HRESULT(-1), e.to_string()))?;

        Ok(Self {
            width,
            height,
            origin: [0, 0],
            scale_factor,
            req_tx,
            res_rx,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn origin(&self) -> [i32; 2] {
        self.origin
    }

    pub fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    pub fn capture_frame(&self) -> Result<CapturedFrame> {
        self.req_tx
            .send(())
            .map_err(|e| windows::core::Error::new(windows::core::HRESULT(-1), e.to_string()))?;
        self.res_rx
            .recv()
            .map_err(|e| windows::core::Error::new(windows::core::HRESULT(-1), e.to_string()))?
    }
}

/// Ensure the current process and thread are attached to the interactive desktop (`WinSta0\Default`).
/// Prevents E_ACCESSDENIED and handle errors when running under sandboxed shells, IDE subshells, or services.
pub fn attach_interactive_desktop() {
    unsafe {
        use windows::core::w;
        let access = 0x1000_0000u32;
        match OpenWindowStationW(w!("WinSta0"), false, access) {
            Ok(hwinsta) => {
                let _ = SetProcessWindowStation(hwinsta);
                let _ = CloseWindowStation(hwinsta);
            }
            Err(e) => log::warn!("OpenWindowStationW WinSta0 failed: {e}"),
        }
        match OpenDesktopW(w!("default"), DESKTOP_CONTROL_FLAGS(0), false, access) {
            Ok(hdesk) => {
                let _ = SetThreadDesktop(hdesk);
                let _ = CloseDesktop(hdesk);
            }
            Err(e) => log::warn!("OpenDesktopW default failed: {e}"),
        }
    }
}

/// Captured frame backed either by a live D3D11 VRAM SRV (DXGI zero-copy) or CPU BGRA8 bytes.
pub enum DesktopFrame {
    Vram {
        width: u32,
        height: u32,
        srv: ID3D11ShaderResourceView,
        capture_us: u64,
    },
    Cpu(CapturedFrame),
}

impl DesktopFrame {
    pub fn width(&self) -> u32 {
        match self {
            Self::Vram { width, .. } => *width,
            Self::Cpu(f) => f.width,
        }
    }

    pub fn height(&self) -> u32 {
        match self {
            Self::Vram { height, .. } => *height,
            Self::Cpu(f) => f.height,
        }
    }

    pub fn capture_us(&self) -> u64 {
        match self {
            Self::Vram { capture_us, .. } => *capture_us,
            Self::Cpu(f) => f.capture_us,
        }
    }
}

/// Unified desktop capture engine supporting hardware zero-copy DXGI with seamless GDI BitBlt fallback.
pub enum DesktopCapture {
    Dxgi(DxgiCapture),
    Gdi(GdiCapture),
}

impl DesktopCapture {
    pub fn new() -> Result<Self> {
        attach_interactive_desktop();
        match DxgiCapture::new() {
            Ok(dxgi) => {
                log::info!(
                    "Desktop capture initialized via DXGI Output Duplication ({})",
                    dxgi.adapter_name()
                );
                Ok(Self::Dxgi(dxgi))
            }
            Err(e) => {
                log::warn!("DXGI Desktop Duplication unavailable ({e}). Falling back to GDI BitBlt capture.");
                let gdi = GdiCapture::new()?;
                log::info!(
                    "Desktop capture initialized via Win32 GDI BitBlt ({}x{})",
                    gdi.width(),
                    gdi.height()
                );
                Ok(Self::Gdi(gdi))
            }
        }
    }

    pub fn capture_frame_prefer_vram(&mut self) -> Result<DesktopFrame> {
        match self {
            Self::Dxgi(dxgi) => match dxgi.capture_frame_vram() {
                Ok((width, height, srv, capture_us)) => Ok(DesktopFrame::Vram {
                    width,
                    height,
                    srv,
                    capture_us,
                }),
                Err(e)
                    if e.code() == DXGI_ERROR_WAIT_TIMEOUT
                        || e.code() == DXGI_ERROR_ACCESS_LOST =>
                {
                    Err(e)
                }
                Err(e) => {
                    log::warn!("DXGI VRAM capture failed ({e}). Switching to GDI BitBlt fallback.");
                    let gdi = GdiCapture::new()?;
                    let frame = gdi.capture_frame()?;
                    *self = Self::Gdi(gdi);
                    Ok(DesktopFrame::Cpu(frame))
                }
            },
            Self::Gdi(gdi) => gdi.capture_frame().map(DesktopFrame::Cpu),
        }
    }

    /// Borrow CPU BGRA8 bytes directly or trigger a one-time lazy readback from `gpu_tex`.
    pub fn ensure_cpu_bgra<'a>(&mut self, frame: &'a DesktopFrame) -> Result<Cow<'a, [u8]>> {
        match frame {
            DesktopFrame::Cpu(f) => Ok(Cow::Borrowed(&f.data)),
            DesktopFrame::Vram { .. } => match self {
                Self::Dxgi(dxgi) => Ok(Cow::Owned(dxgi.readback_last_frame()?)),
                Self::Gdi(_) => Err(windows::core::Error::new(
                    windows::core::HRESULT(-1),
                    "vram frame without dxgi capture",
                )),
            },
        }
    }

    /// Crop a sub-region `[x1, y1, x2, y2]` in monitor-local physical pixels.
    /// Returns `(width, height, bgra_bytes, zero_copy)`.
    pub fn crop_region(
        &mut self,
        rect: [u32; 4],
        last_cpu: Option<&[u8]>,
    ) -> Result<(u32, u32, Vec<u8>, bool)> {
        match self {
            Self::Dxgi(dxgi) => {
                let (cw, ch, pixels) = dxgi.crop_region(rect)?;
                Ok((cw, ch, pixels, true))
            }
            Self::Gdi(gdi) => {
                let (w, h) = (gdi.width(), gdi.height());
                let [x1, y1, x2, y2] = rect;
                let cw = x2.saturating_sub(x1).min(w.saturating_sub(x1));
                let ch = y2.saturating_sub(y1).min(h.saturating_sub(y1));
                let Some(buf) = last_cpu else {
                    return Ok((0, 0, Vec::new(), false));
                };
                if cw == 0 || ch == 0 || buf.len() < (w * h * 4) as usize {
                    return Ok((0, 0, Vec::new(), false));
                }
                let row_bytes = cw as usize * 4;
                let stride = w as usize * 4;
                let mut out = vec![0u8; row_bytes * ch as usize];
                for row in 0..ch as usize {
                    let src_off = (y1 as usize + row) * stride + x1 as usize * 4;
                    out[row * row_bytes..(row + 1) * row_bytes]
                        .copy_from_slice(&buf[src_off..src_off + row_bytes]);
                }
                Ok((cw, ch, out, false))
            }
        }
    }

    #[allow(dead_code)]
    pub fn capture_frame(&mut self) -> Result<CapturedFrame> {
        match self {
            Self::Dxgi(dxgi) => match dxgi.capture_frame() {
                Ok(frame) => Ok(frame),
                Err(e)
                    if e.code() == DXGI_ERROR_WAIT_TIMEOUT
                        || e.code() == DXGI_ERROR_ACCESS_LOST =>
                {
                    Err(e)
                }
                Err(e) => {
                    log::warn!(
                        "DXGI capture frame failed ({e}). Switching to GDI BitBlt fallback."
                    );
                    let gdi = GdiCapture::new()?;
                    let frame = gdi.capture_frame()?;
                    *self = Self::Gdi(gdi);
                    Ok(frame)
                }
            },
            Self::Gdi(gdi) => gdi.capture_frame(),
        }
    }

    pub fn gpu(&self) -> Option<(ID3D11Device, ID3D11DeviceContext)> {
        match self {
            Self::Dxgi(d) => Some((d.device.clone(), d.context.clone())),
            Self::Gdi(_) => None,
        }
    }

    pub fn width(&self) -> u32 {
        match self {
            Self::Dxgi(d) => d.width(),
            Self::Gdi(g) => g.width(),
        }
    }

    pub fn height(&self) -> u32 {
        match self {
            Self::Dxgi(d) => d.height(),
            Self::Gdi(g) => g.height(),
        }
    }

    pub fn origin(&self) -> [i32; 2] {
        match self {
            Self::Dxgi(d) => d.origin(),
            Self::Gdi(g) => g.origin(),
        }
    }

    pub fn scale_factor(&self) -> f32 {
        match self {
            Self::Dxgi(d) => d.scale_factor(),
            Self::Gdi(g) => g.scale_factor(),
        }
    }
}

pub fn standalone_device() -> Result<(ID3D11Device, ID3D11DeviceContext)> {
    let mut dev: Option<ID3D11Device> = None;
    let mut ctx: Option<ID3D11DeviceContext> = None;
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_FLAG(0),
            None,
            D3D11_SDK_VERSION,
            Some(&mut dev),
            None,
            Some(&mut ctx),
        )?;
    }
    Ok((dev.unwrap(), ctx.unwrap()))
}
