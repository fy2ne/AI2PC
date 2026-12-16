/**
 * Action Dispatch Example — AI2PC TypeScript SDK (`ai2pc`)
 */

import { Ai2pcClient } from '../src/index.js';

async function main(): Promise<void> {
  const token = process.env['AI2PC_TOKEN'];
  const client = new Ai2pcClient({
    mode: token ? 'ACT' : 'PLAN',
    ...(token ? { token } : {}),
  });
  await client.connect();
  await client.waitForHydration();

  const state = client.getState();
  const submitBtn = client
    .query()
    .ofType('BUTTON')
    .withLabel(/search|submit|go|ok/i)
    .notDisabled()
    .first();

  if (submitBtn) {
    const res = await client.agent().click(submitBtn.id, {
      expected_seq: state.seq,
      verify_ms: 150,
    });
    console.log(`Result: route=${res.route}, ok=${res.ok}, simulated=${res.simulated ?? false}`);
  }

  client.close();
}

main().catch(console.error);
