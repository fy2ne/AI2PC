#![cfg(target_os = "windows")]

use ai2pc_core::GpuBoxDesc;
use ai2pcd::compute::D3d11Pipeline;

fn canonical_digest(boxes: &[GpuBoxDesc]) -> u64 {
    let mut sorted = boxes.to_vec();
    sorted.sort_by_key(|b| {
        (
            b.y1,
            b.x1,
            b.y2,
            b.x2,
            b.pixel_count,
            b.dhash,
            b.interior_luma_var,
            b.dominant_rgba,
        )
    });
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in &sorted {
        for field in [
            b.x1 as u64,
            b.y1 as u64,
            b.x2 as u64,
            b.y2 as u64,
            b.pixel_count as u64,
            b.perimeter_edge_count as u64,
            b.interior_luma_var as u64,
            b.fg_bg_contrast as u64,
            b.border_sat_halo as u64,
            b.motion_energy as u64,
            b.dominant_rgba as u64,
            b.dhash,
            b.flags as u64,
        ] {
            for byte in field.to_le_bytes() {
                h ^= byte as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h
}

#[test]
fn finds_solid_blocks() {
    let Ok((dev, ctx)) = ai2pcd::capture::standalone_device() else {
        return;
    };
    let (w, h) = (640u32, 360u32);
    let mut px = vec![245u8; (w * h * 4) as usize];
    for y in 100..180 {
        for x in 200..420 {
            let o = ((y * w + x) * 4) as usize;
            px[o..o + 3].copy_from_slice(&[30, 80, 200]);
        }
    }
    let mut pl = D3d11Pipeline::new(&dev, &ctx, w, h).unwrap();
    let boxes = pl.execute_frame(&px).unwrap();
    assert!(
        boxes
            .iter()
            .any(|b| b.x1 <= 210 && b.x2 >= 410 && b.y1 <= 110 && b.y2 >= 170),
        "{} boxes",
        boxes.len()
    );
}

#[test]
fn four_fixtures_deterministic_and_bright_slab_no_u32_overflow() {
    let Ok((dev, ctx)) = ai2pcd::capture::standalone_device() else {
        return;
    };

    // F1: 1080p grid (same generator as benchmark.rs)
    let (w1, h1) = (1920u32, 1080u32);
    let mut f1 = vec![245u8; (w1 * h1 * 4) as usize];
    for y in 0..h1 {
        for x in 0..w1 {
            if (x / 96 + y / 48) % 2 == 0 && x % 96 > 4 && y % 48 > 4 {
                let o = ((y * w1 + x) * 4) as usize;
                f1[o..o + 3].copy_from_slice(&[40, 90, 200]);
            }
        }
    }
    let mut pl1 = D3d11Pipeline::new(&dev, &ctx, w1, h1).unwrap();
    let b1_a = pl1.execute_frame(&f1).unwrap();
    let srv1 = pl1.upload_once_srv(&f1);
    let b1_b = pl1.execute_vram_srv(&srv1).unwrap();
    assert!(!b1_a.is_empty(), "F1 must detect blocks");
    assert_eq!(
        canonical_digest(&b1_a),
        canonical_digest(&b1_b),
        "F1 cpu-upload vs vram-srv canonical digest mismatch"
    );

    // F2: dense multi-component checkerboard forcing SLM spill (>16 slots in a 16x16 tile)
    let mut f2 = vec![240u8; (640 * 360 * 4) as usize];
    for y in 0..360u32 {
        for x in 0..640u32 {
            if (x / 8) % 2 == 0 && (y / 8) % 2 == 0 && (x % 8) >= 1 && (y % 8) >= 1 {
                let o = ((y * 640 + x) * 4) as usize;
                let shade = ((x * 7 + y * 13) % 180) as u8;
                f2[o..o + 3].copy_from_slice(&[shade, 200 - shade, 120]);
            }
        }
    }
    let mut pl2 = D3d11Pipeline::new(&dev, &ctx, 640, 360).unwrap();
    let b2_a = pl2.execute_frame(&f2).unwrap();
    let b2_b = pl2.execute_frame(&f2).unwrap();
    assert!(!b2_a.is_empty(), "F2 dense fixture must detect components");
    assert_eq!(canonical_digest(&b2_a), canonical_digest(&b2_b));

    // F3: odd resolutions (1366x768, 1279x719)
    for (w, h) in [(1366u32, 768u32), (1279u32, 719u32)] {
        let mut px = vec![235u8; (w * h * 4) as usize];
        for y in 60..220u32 {
            for x in 80..320u32 {
                let o = ((y * w + x) * 4) as usize;
                px[o..o + 3].copy_from_slice(&[35, 110, 210]);
            }
        }
        let mut pl = D3d11Pipeline::new(&dev, &ctx, w, h).unwrap();
        let boxes = pl.execute_frame(&px).unwrap();
        assert!(
            boxes.iter().any(|b| b.x1 <= 90 && b.x2 >= 310),
            "F3 {w}x{h} missed block ({} boxes)",
            boxes.len()
        );
    }

    // F4: bright white slab covering ~80% of 1080p (>51% triggers u32 overflow in v1.0.0!)
    // Exact 64-bit luma_sq accumulation must report interior_luma_var == 0 (not wrapped junk).
    let mut f4 = vec![20u8; (w1 * h1 * 4) as usize];
    for y in 40..(h1 - 40) {
        for x in 40..(w1 - 40) {
            let o = ((y * w1 + x) * 4) as usize;
            f4[o..o + 3].copy_from_slice(&[255, 255, 255]);
        }
    }
    let mut pl4 = D3d11Pipeline::new(&dev, &ctx, w1, h1).unwrap();
    let b4 = pl4.execute_frame(&f4).unwrap();
    let big_slab = b4
        .iter()
        .max_by_key(|b| b.pixel_count)
        .expect("F4 must detect bright slab");
    assert!(
        big_slab.pixel_count > (w1 * h1) / 2,
        "expected >51% coverage slab, got {} px",
        big_slab.pixel_count
    );
    assert_eq!(
        big_slab.interior_luma_var, 0,
        "uniform bright slab variance must be 0 (got {}) — u32 luma_sq overflow?",
        big_slab.interior_luma_var
    );
    println!(
        "fixtures ok: F1={}({:#018x}) F2={}({:#018x}) F4_slab_px={} F4_var={}",
        b1_a.len(),
        canonical_digest(&b1_a),
        b2_a.len(),
        canonical_digest(&b2_a),
        big_slab.pixel_count,
        big_slab.interior_luma_var,
    );
}
