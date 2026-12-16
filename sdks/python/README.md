# `ai2pc` — Python SDK

Cross-platform, zero-dependency Python SDK for the **AI2PC/3.0** protocol (formerly VACT).

## Installation

```bash
pip install ai2pc
```

No mandatory OS-specific dependencies: uses Python stdlib for TCP loopback, POSIX Unix Domain Sockets, and Windows Named Pipes (`ctypes` kernel32, with optional `pywin32` support).

## Quickstart (Sync)

```python
from ai2pc import Ai2pcClient, CapabilityMode

# Safe read-only perception by default (OBSERVE)
with Ai2pcClient(mode=CapabilityMode.OBSERVE, codec="binary") as client:
    scene = client.get_scene()
    print(scene.active_window, scene.viewport.width, scene.viewport.height)
```

For `ASSIST` or `ACT` modes, supply the daemon's bearer token:

```python
import os
from ai2pc import Ai2pcClient, CapabilityMode

with Ai2pcClient(mode=CapabilityMode.ACT, token=os.environ["AI2PC_TOKEN"]) as client:
    scene = client.get_scene()
    res = client.click(target_id=42, expected_seq=scene.seq, verify_ms=150)
    print(res.ok, res.route, res.simulated)
```

## Quickstart (Async)

```python
import asyncio
from ai2pc import AsyncAi2pcClient, CapabilityMode

async def main() -> None:
    async with AsyncAi2pcClient(mode=CapabilityMode.OBSERVE) as client:
        async for frame in client.frames():
            print(frame)
            break

asyncio.run(main())
```

## Testing

```bash
pytest
# or with stdlib only:
python -m unittest discover -s tests
```

## License

Licensed under **Apache-2.0** — Copyright 2026 **fy2ne** ([fy2ne/AI2PC](https://github.com/fy2ne/AI2PC)).
