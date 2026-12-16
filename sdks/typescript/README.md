# `ai2pc` — TypeScript / Node.js SDK

TypeScript / Node.js SDK for the **AI2PC/3.0** protocol (formerly VACT) — real-time hardware-accelerated vector scene graph streaming and OS action dispatch for autonomous AI agents.

## Installation

```bash
npm install ai2pc
```

## Quick Start

```typescript
import { Ai2pcClient } from 'ai2pc';

// Read-only by default (mode: 'OBSERVE')
const client = new Ai2pcClient({
  mode: 'OBSERVE',
  codec: 'binary',
});
await client.connect();

client.on('snapshot', (graph) => {
  console.log(`Loaded: ${graph.active_window} (${graph.viewport.width}x${graph.viewport.height})`);
});

client.on('diff', (diff) => {
  console.log(`Frame #${diff.seq}: ${diff.mutations.length} mutations`);
});
```

### Query & Action Dispatch

For `ASSIST` or `ACT` capability modes, pass the daemon's bearer token:

```typescript
const client = new Ai2pcClient({
  mode: 'ACT',
  token: process.env.AI2PC_TOKEN,
});
await client.connect();
await client.waitForHydration();

const btn = client.query()
  .ofType('BUTTON')
  .withLabel(/submit|send/i)
  .interactable()
  .notDisabled()
  .first();

if (btn) {
  const res = await client.agent().click(btn.id, {
    expected_seq: client.getState().seq,
    verify_ms: 150,
  });
  console.log(`Dispatched via ${res.route} (ok=${res.ok}, simulated=${res.simulated ?? false})`);
}
```

## Wire Protocol (`AI2PC/3.0`)

- Framing: 4-byte little-endian length prefix (`MAX_FRAME_BYTES = 10 MiB`)
- Binary wire: `b"A2PC"` v3 canonical codec (default) with string-pooled flat subtrees, FIDES taint metadata, and strict depth/node/decoded-byte limits
- JSON wire: opt-in (`codec: 'json'`)
- Capability modes: `OBSERVE` (default), `PLAN` (dry-run `simulated: true`), `ASSIST`, `ACT`

## Testing & Build

```bash
npm test
npm run typecheck
npm run build
```

## License

Licensed under **Apache-2.0** — Copyright 2026 **fy2ne** ([fy2ne/AI2PC](https://github.com/fy2ne/AI2PC)).
