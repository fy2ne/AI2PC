/**
 * Basic Connection Example — AI2PC TypeScript SDK (`ai2pc`)
 */

import { Ai2pcClient } from '../src/index.js';

async function main(): Promise<void> {
  const client = new Ai2pcClient({ mode: 'OBSERVE', codec: 'binary' });

  client.on('snapshot', (graph) => {
    console.log(
      `[SNAPSHOT] protocol=${graph.protocol} seq=#${graph.seq} window=${graph.active_window ?? 'None'} ` +
        `viewport=${graph.viewport.width}x${graph.viewport.height}@${graph.viewport.scale_factor}x`,
    );
  });

  client.on('diff', (diff) => {
    if (diff.mutations.length === 0) return;
    console.log(`[DIFF] seq=#${diff.seq} ack=#${diff.ack_seq} mutations=${diff.mutations.length}`);
  });

  client.on('error', (err) => {
    console.error('[CLIENT ERROR]:', err.message);
  });

  await client.connect();

  process.on('SIGINT', () => {
    client.close();
    process.exit(0);
  });
}

main().catch(console.error);
