/**
 * Authentic raw-byte collector for actual `@trustwallet/wallet-core` (3.1.0 / 3.1.1 WASM).
 *
 * Calls `core.PrivateKey.create().data()` (32 bytes per private key from the WASM
 * `random_buffer` RNG: 32-bit seeded std::mt19937 in 3.1.0, Web Crypto CSPRNG in 3.1.1)
 * and writes raw bytes directly to stdout.
 *
 * Usage: node collect_trust_wallet.js <nbytes>   (cwd = target dir containing node_modules)
 */
"use strict";

const path = require("path");
const { initWasm } = require(path.join(process.cwd(), "node_modules", "@trustwallet", "wallet-core"));

function writeChunk(buf) {
  return new Promise((resolve, reject) => {
    if (process.stdout.write(buf)) {
      resolve();
    } else {
      process.stdout.once("drain", resolve);
      process.stdout.once("error", reject);
    }
  });
}

(async () => {
  const nbytes = Number.parseInt(process.argv[2], 10);
  if (!Number.isFinite(nbytes) || nbytes <= 0) {
    console.error("Usage: node collect_trust_wallet.js <nbytes>");
    process.exit(2);
  }

  const core = await initWasm();
  const chunkSize = 65536;
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = nbytes;

  while (remaining > 0) {
    const target = Math.min(chunkSize, remaining);
    let offset = 0;
    while (offset < target) {
      const pk = core.PrivateKey.create();
      const raw = pk.data();
      const take = Math.min(raw.length, target - offset);
      buf.set(take === raw.length ? raw : raw.subarray(0, take), offset);
      pk.delete();
      offset += take;
    }
    await writeChunk(target === chunkSize ? buf : buf.subarray(0, target));
    remaining -= target;
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
