# AI2PC Agent Runner (`ai2pc-agent`)

Standalone autonomous desktop agent runner for the **AI2PC/3.0** protocol (formerly VACT), powered by offline **Needle Local** (`needle3`).

## Setup

```bash
cd apps/agent-runner
npm install
pip install cactus-needle
```

Configure `.env` (see `.env.example`):

```env
AI2PC_MODE=OBSERVE
# AI2PC_TOKEN=<token-from-ai2pcd>
# NEEDLE_PYTHON=python
# NEEDLE_SIDECAR_URL=http://127.0.0.1:8765
# AI2PC_STEP_DELAY_MS=150
```

## Running

1. Start the daemon:
   ```powershell
   cargo run -p ai2pcd -- start --allow-control
   ```
2. Optional: run the sidecar manually (otherwise spawned automatically):
   ```powershell
   python -u apps/agent-runner/needle_sidecar.py
   ```
3. Run a mission:
   ```powershell
   npm.cmd run dev --prefix apps/agent-runner -- --mode ACT --token $env:AI2PC_TOKEN --max-steps 20 --mission "YOUR MISSION"
   ```

Press `F12` at any time to engage the hardware emergency kill-switch.

## Testing

```bash
npm test
npm run typecheck
```

## Attribution & License

- Powered by **Needle 3** by Cactus Compute (Apache-2.0, called over localhost).
- Licensed under **Apache-2.0** — Copyright 2026 **fy2ne** ([fy2ne/AI2PC](https://github.com/fy2ne/AI2PC)).
