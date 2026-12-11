/**
 * Authentic raw-byte collector for actual `crypto-js` (3.3.0 / 4.0.0).
 *
 * Repeatedly calls `CryptoJS.lib.WordArray.random(32)` (256-bit random key/salt generation:
 * `Math.random()`-seeded Multiply-With-Carry in 3.3.0 vs. OS CSPRNG `crypto.randomBytes`
 * in 4.0.0) and writes raw bytes directly to stdout.
 *
 * Usage: node collect_crypto_js.js <nbytes>
 */
"use strict";

const path = require("path");
const CryptoJS = require(path.join(process.cwd(), "node_modules", "crypto-js"));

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
    console.error("Usage: node collect_crypto_js.js <nbytes>");
    process.exit(2);
  }

  const chunkSize = 65536;
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = nbytes;

  while (remaining > 0) {
    const target = Math.min(chunkSize, remaining);
    let offset = 0;
    while (offset < target) {
      const step = Math.min(32, target - offset);
      const wa = CryptoJS.lib.WordArray.random(step);
      const raw = Buffer.from(wa.toString(CryptoJS.enc.Hex), "hex");
      raw.copy(buf, offset, 0, step);
      offset += step;
    }
    await writeChunk(target === chunkSize ? buf : buf.subarray(0, target));
    remaining -= target;
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
