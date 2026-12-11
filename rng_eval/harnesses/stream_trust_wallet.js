#!/usr/bin/env node
/**
 * Raw byte streaming harness for real @trustwallet/wallet-core (v3.1.0 / v3.1.1).
 *
 * Calls the actual WASM module's `core.PrivateKey.create().data()` (32 raw bytes/key):
 * - In v3.1.0 (CVE-2023-31290), WASM key generation uses std::mt19937 seeded with 32 bits.
 * - In v3.1.1, WASM key generation was patched to use a cryptographic RNG.
 */
'use strict';

const { initWasm } = require('@trustwallet/wallet-core');

const limit = process.argv.length > 2 ? BigInt(process.argv[2]) : 0n;
const BATCH_KEYS = 512; // 512 * 32 = 16,384 bytes per write

process.stdout.on('error', (err) => {
  if (err && err.code === 'EPIPE') {
    process.exit(0);
  }
  throw err;
});

function writeChunk(buf) {
  return new Promise((resolve, reject) => {
    const ok = process.stdout.write(buf);
    if (ok) {
      resolve();
    } else {
      process.stdout.once('drain', resolve);
      process.stdout.once('error', reject);
    }
  });
}

(async () => {
  const core = await initWasm();
  let written = 0n;
  const buf = Buffer.allocUnsafe(BATCH_KEYS * 32);

  while (limit === 0n || written < limit) {
    let off = 0;
    for (let i = 0; i < BATCH_KEYS; i++) {
      const pk = core.PrivateKey.create();
      const arr = pk.data();
      buf.set(arr, off);
      pk.delete();
      off += 32;
    }
    let slice = buf;
    if (limit > 0n) {
      const rem = limit - written;
      if (rem < BigInt(buf.length)) {
        slice = buf.subarray(0, Number(rem));
      }
    }
    try {
      await writeChunk(slice);
    } catch (err) {
      if (err && err.code === 'EPIPE') break;
      throw err;
    }
    written += BigInt(slice.length);
  }
})().catch((err) => {
  if (err && err.code === 'EPIPE') process.exit(0);
  console.error(err);
  process.exit(1);
});
