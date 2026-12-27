"""3/3 hardware bench gate for V3-GPU-04 (pass2_ccl.hlsl 16-slot SLM vs ff7280c baseline).

Runs the compiled release binary `target/release/ai2pcd.exe bench --iterations 100`
and checks that:
1. boxes == 470 (1080p grid F1 matches baseline count)
2. pass2 GPU avg < 3779 us (strictly faster than best of 3 baseline ff7280c runs)
3. vram-srv p50 < 5358 us (strictly faster than best of 3 baseline ff7280c runs)
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

BASELINE_PASS2_US = 3779.0
BASELINE_VRAM_P50_US = 5358.0


def main() -> None:
    exe = Path(r"target\release\ai2pcd.exe")
    proc = subprocess.run(
        [str(exe), "bench", "--iterations", "100"],
        capture_output=True,
        text=True,
        check=True,
    )
    out = proc.stdout + "\n" + proc.stderr
    m_gpu = re.search(
        r"pass0=(\d+)us\s+pass1=(\d+)us\s+pass2=(\d+)us\s+total_gpu=(\d+)us", out
    )
    m_vram = re.search(
        r"d3d11 vram-srv 1920x1080 x100: boxes=(\d+)\s+mean (\d+)us\s+p50 (\d+)us\s+p99 (\d+)us",
        out,
    )
    if not m_gpu or not m_vram:
        print(json.dumps({"valid": False, "score": 0.0, "baseline": BASELINE_PASS2_US, "metrics": {"raw": out}}))
        return

    pass0, pass1, pass2, total_gpu = (int(x) for x in m_gpu.groups())
    boxes, vram_mean, vram_p50, vram_p99 = (int(x) for x in m_vram.groups())
    valid = (
        boxes == 470
        and pass2 < BASELINE_PASS2_US
        and vram_p50 < BASELINE_VRAM_P50_US
    )
    # frontier_verify bench requires score > baseline; use speedup ratio (baseline / current).
    speedup = BASELINE_PASS2_US / max(pass2, 1)
    print(
        json.dumps(
            {
                "valid": valid,
                "score": round(speedup, 4),
                "baseline": 1.0,
                "metrics": {
                    "boxes": boxes,
                    "pass0_us": pass0,
                    "pass1_us": pass1,
                    "pass2_us": pass2,
                    "total_gpu_us": total_gpu,
                    "vram_mean_us": vram_mean,
                    "vram_p50_us": vram_p50,
                    "vram_p99_us": vram_p99,
                    "baseline_pass2_us": BASELINE_PASS2_US,
                    "baseline_vram_p50_us": BASELINE_VRAM_P50_US,
                },
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
