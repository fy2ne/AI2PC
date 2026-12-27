//! Pure-Rust CPU box/edge/CCL fallback implementing [`ComputeBackend`].
//!
//! Used on headless Linux VMs/CI and macOS hosts without a GPU compute driver.
//! Downsamples BGRA8 2x2 to luma, computes a gradient edge mask, labels
//! connected non-edge components with union-find, and emits canonical
//! [`GpuBoxDesc`] records matching the shader backend's coordinate contract.

use std::collections::HashMap;

use ai2pc_core::GpuBoxDesc;

use crate::{ComputeBackend, PalError, PalErrorKind, PalResult};

const MAX_SLOTS: usize = 1024;
const MIN_BOX_SIDE: u32 = 4;

/// Pure-Rust CPU box segmentation fallback.
pub struct CpuComputeBackend {
    w: u32,
    h: u32,
    edge_thresh: u16,
    prev_luma: Vec<u8>,
}

impl CpuComputeBackend {
    pub fn new(w: u32, h: u32) -> Self {
        let hw = w.div_ceil(2) as usize;
        let hh = h.div_ceil(2) as usize;
        Self {
            w,
            h,
            edge_thresh: 24,
            prev_luma: vec![0u8; hw * hh],
        }
    }

    pub fn with_edge_threshold(mut self, thresh: u16) -> Self {
        self.edge_thresh = thresh;
        self
    }
}

struct Accum {
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
    pixels: u32,
    edge_hits: u32,
    motion_sum: u64,
    luma_sum: u64,
    luma_sq_sum: u64,
    r_sum: u64,
    g_sum: u64,
    b_sum: u64,
}

impl Accum {
    fn new(x: u32, y: u32) -> Self {
        Self {
            min_x: x,
            min_y: y,
            max_x: x,
            max_y: y,
            pixels: 0,
            edge_hits: 0,
            motion_sum: 0,
            luma_sum: 0,
            luma_sq_sum: 0,
            r_sum: 0,
            g_sum: 0,
            b_sum: 0,
        }
    }
}

fn find_root(parent: &mut [u32], mut x: u32) -> u32 {
    while parent[x as usize] != x {
        let p = parent[x as usize];
        parent[x as usize] = parent[p as usize];
        x = p;
    }
    x
}

fn union(parent: &mut [u32], a: u32, b: u32) {
    let ra = find_root(parent, a);
    let rb = find_root(parent, b);
    if ra == rb {
        return;
    }
    if ra < rb {
        parent[rb as usize] = ra;
    } else {
        parent[ra as usize] = rb;
    }
}

impl ComputeBackend for CpuComputeBackend {
    fn resize(&mut self, w: u32, h: u32) -> PalResult<()> {
        self.w = w;
        self.h = h;
        let hw = w.div_ceil(2) as usize;
        let hh = h.div_ceil(2) as usize;
        self.prev_luma = vec![0u8; hw * hh];
        Ok(())
    }

    fn execute_frame(&mut self, bgra: &[u8]) -> PalResult<Vec<GpuBoxDesc>> {
        let (w, h) = (self.w, self.h);
        if w == 0 || h == 0 {
            return Ok(Vec::new());
        }
        let expected = w as usize * h as usize * 4;
        if bgra.len() < expected {
            return Err(PalError::new(
                PalErrorKind::Io,
                format!("frame too small: got {} bytes, need {expected}", bgra.len()),
            ));
        }

        let hw = w.div_ceil(2) as usize;
        let hh = h.div_ceil(2) as usize;
        let n = hw * hh;
        if self.prev_luma.len() != n {
            self.prev_luma.resize(n, 0);
        }

        // Pass 0: 2x2 downsample to luma + representative RGB.
        let mut luma = vec![0u8; n];
        let mut rgb = vec![[0u8; 3]; n];
        for hy in 0..hh {
            let sy = (hy * 2).min(h as usize - 1);
            let sy2 = (sy + 1).min(h as usize - 1);
            for hx in 0..hw {
                let sx = (hx * 2).min(w as usize - 1);
                let sx2 = (sx + 1).min(w as usize - 1);
                let mut r = 0u32;
                let mut g = 0u32;
                let mut b = 0u32;
                for &(py, px) in &[(sy, sx), (sy, sx2), (sy2, sx), (sy2, sx2)] {
                    let o = (py * w as usize + px) * 4;
                    b += bgra[o] as u32;
                    g += bgra[o + 1] as u32;
                    r += bgra[o + 2] as u32;
                }
                let r8 = (r / 4) as u8;
                let g8 = (g / 4) as u8;
                let b8 = (b / 4) as u8;
                let idx = hy * hw + hx;
                rgb[idx] = [r8, g8, b8];
                luma[idx] = ((r8 as u32 * 54 + g8 as u32 * 183 + b8 as u32 * 19) >> 8) as u8;
            }
        }

        // Pass 1: gradient edge mask (color + luma delta).
        let mut edge = vec![false; n];
        let thresh = self.edge_thresh as i32;
        for hy in 0..hh {
            for hx in 0..hw {
                if hx == 0 || hy == 0 || hx + 1 == hw || hy + 1 == hh {
                    edge[hy * hw + hx] = false;
                    continue;
                }
                let c = hy * hw + hx;
                let l = c - 1;
                let r = c + 1;
                let u = c - hw;
                let d = c + hw;
                let dl = (luma[r] as i32 - luma[l] as i32)
                    .abs()
                    .max((luma[d] as i32 - luma[u] as i32).abs());
                let dc = (rgb[r][0] as i32 - rgb[l][0] as i32)
                    .abs()
                    .max((rgb[r][1] as i32 - rgb[l][1] as i32).abs())
                    .max((rgb[r][2] as i32 - rgb[l][2] as i32).abs())
                    .max((rgb[d][0] as i32 - rgb[u][0] as i32).abs())
                    .max((rgb[d][1] as i32 - rgb[u][1] as i32).abs())
                    .max((rgb[d][2] as i32 - rgb[u][2] as i32).abs());
                edge[c] = dl.max(dc) >= thresh;
            }
        }

        // Pass 2: 4-connected union-find on non-edge pixels.
        let mut parent: Vec<u32> = (0..n as u32).collect();
        for hy in 0..hh {
            for hx in 0..hw {
                let c = hy * hw + hx;
                if edge[c] {
                    continue;
                }
                if hx > 0 && !edge[c - 1] {
                    union(&mut parent, c as u32, (c - 1) as u32);
                }
                if hy > 0 && !edge[c - hw] {
                    union(&mut parent, c as u32, (c - hw) as u32);
                }
            }
        }

        let mut accums: HashMap<u32, Accum> = HashMap::new();
        for hy in 0..hh {
            for hx in 0..hw {
                let c = hy * hw + hx;
                if edge[c] {
                    continue;
                }
                let root = find_root(&mut parent, c as u32);
                let a = accums
                    .entry(root)
                    .or_insert_with(|| Accum::new(hx as u32, hy as u32));
                a.min_x = a.min_x.min(hx as u32);
                a.min_y = a.min_y.min(hy as u32);
                a.max_x = a.max_x.max(hx as u32);
                a.max_y = a.max_y.max(hy as u32);
                a.pixels += 1;
                let lum = luma[c] as u64;
                a.luma_sum += lum;
                a.luma_sq_sum += lum * lum;
                a.r_sum += rgb[c][0] as u64;
                a.g_sum += rgb[c][1] as u64;
                a.b_sum += rgb[c][2] as u64;
                a.motion_sum += luma[c].abs_diff(self.prev_luma[c]) as u64;
                if (hx > 0 && edge[c - 1])
                    || (hx + 1 < hw && edge[c + 1])
                    || (hy > 0 && edge[c - hw])
                    || (hy + 1 < hh && edge[c + hw])
                {
                    a.edge_hits += 1;
                }
            }
        }

        self.prev_luma = luma;

        let mut boxes: Vec<GpuBoxDesc> = accums
            .into_values()
            .filter_map(|a| {
                let x1 = a.min_x * 2;
                let y1 = a.min_y * 2;
                let x2 = ((a.max_x + 1) * 2).min(w);
                let y2 = ((a.max_y + 1) * 2).min(h);
                let bw = x2.saturating_sub(x1);
                let bh = y2.saturating_sub(y1);
                if bw < MIN_BOX_SIDE || bh < MIN_BOX_SIDE || a.pixels < 4 {
                    return None;
                }
                let count = a.pixels as u64;
                let mean = a.luma_sum / count;
                let mean_sq = a.luma_sq_sum / count;
                let var = mean_sq.saturating_sub(mean * mean).min(u16::MAX as u64) as u16;
                let r = (a.r_sum / count).min(255) as u32;
                let g = (a.g_sum / count).min(255) as u32;
                let b = (a.b_sum / count).min(255) as u32;
                let motion = (a.motion_sum / count).min(u16::MAX as u64) as u16;
                // Sample a deterministic 8x8 dHash across the bounding box inside BGRA.
                let dhash = compute_box_dhash(bgra, w, h, x1, y1, x2, y2);
                let dominant_rgba = (r << 24) | (g << 16) | (b << 8) | 0xFF;
                let fg_bg_contrast = if a.edge_hits > 0 { 64 } else { 0 };
                Some(GpuBoxDesc {
                    x1: x1.min(u16::MAX as u32) as u16,
                    y1: y1.min(u16::MAX as u32) as u16,
                    x2: x2.min(u16::MAX as u32) as u16,
                    y2: y2.min(u16::MAX as u32) as u16,
                    pixel_count: a.pixels * 4,
                    perimeter_edge_count: a.edge_hits * 2,
                    corner_edge_hits: 0,
                    interior_luma_var: var,
                    fg_bg_contrast,
                    border_sat_halo: 0,
                    motion_energy: motion,
                    dominant_rgba,
                    dhash,
                    flags: 0,
                    _pad: [0; 3],
                })
            })
            .collect();

        // Deterministic ordering and cap matching MAX_SLOTS.
        boxes.sort_by_key(|b| (b.y1, b.x1, b.y2, b.x2));
        boxes.truncate(MAX_SLOTS);
        Ok(boxes)
    }
}

fn compute_box_dhash(bgra: &[u8], w: u32, h: u32, x1: u32, y1: u32, x2: u32, y2: u32) -> u64 {
    let bw = x2.saturating_sub(x1).max(1);
    let bh = y2.saturating_sub(y1).max(1);
    let mut hash = 0u64;
    let mut bit = 0u32;
    for ry in 0..8u32 {
        let py = (y1 + (ry * bh) / 8).min(h - 1) as usize;
        for rx in 0..8u32 {
            let px1 = (x1 + (rx * bw) / 9).min(w - 1) as usize;
            let px2 = (x1 + ((rx + 1) * bw) / 9).min(w - 1) as usize;
            let o1 = (py * w as usize + px1) * 4;
            let o2 = (py * w as usize + px2) * 4;
            let l1 =
                (bgra[o1 + 2] as u32 * 54 + bgra[o1 + 1] as u32 * 183 + bgra[o1] as u32 * 19) >> 8;
            let l2 =
                (bgra[o2 + 2] as u32 * 54 + bgra[o2 + 1] as u32 * 183 + bgra[o2] as u32 * 19) >> 8;
            if l1 > l2 {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_backend_detects_solid_block_and_is_deterministic() {
        let (w, h) = (320u32, 200u32);
        let mut px = vec![245u8; (w * h * 4) as usize];
        for y in 40..120 {
            for x in 80..220 {
                let o = ((y * w + x) * 4) as usize;
                px[o..o + 4].copy_from_slice(&[200, 90, 40, 255]);
            }
        }
        let mut b = CpuComputeBackend::new(w, h);
        let first = b.execute_frame(&px).unwrap();
        let second = b.execute_frame(&px).unwrap();
        assert!(
            first
                .iter()
                .any(|r| r.x1 <= 90 && r.x2 >= 210 && r.y1 <= 50 && r.y2 >= 110),
            "expected solid block in {:?}",
            first
        );
        assert_eq!(first.len(), second.len());
        assert_eq!(first[0].x1, second[0].x1);
        assert_eq!(first[0].dhash, second[0].dhash);
    }

    #[test]
    fn cpu_backend_rejects_short_buffer() {
        let mut b = CpuComputeBackend::new(64, 64);
        assert!(b.execute_frame(&[0u8; 16]).is_err());
    }
}
