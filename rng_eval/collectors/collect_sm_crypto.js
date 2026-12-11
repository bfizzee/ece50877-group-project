/**
 * Authentic raw-byte collector for actual `sm-crypto` (0.4.0 / 0.5.0).
 *
 * Loads the exact `SecureRandom` instance used by `sm-crypto/src/sm2/utils.js`:
 *   - In 0.4.0: `jsbn.SecureRandom` (Arcfour RC4 seeded from `Math.random()` + `Date.getTime()`
 *     in Node.js because `window` is undefined).
 *   - In 0.5.0: `sm-crypto/src/sm2/rng.js` `SecureRandom` (Arcfour RC4 seeded with 32 bytes
 *     from `crypto.getRandomValues()`).
 *
 * Usage: node collect_sm_crypto.js <nbytes>
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { createRequire } = require("module");

const smRoot = path.join(process.cwd(), "node_modules", "sm-crypto");
const customRngPath = path.join(smRoot, "src", "sm2", "rng.js");

let SecureRandom;
if (fs.existsSync(customRngPath)) {
  ({ SecureRandom } = require(customRngPath));
} else {
  const smRequire = createRequire(path.join(smRoot, "src", "sm2", "utils.js"));
  ({ SecureRandom } = smRequire("jsbn"));
}

const rng = new SecureRandom();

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
    console.error("Usage: node collect_sm_crypto.js <nbytes>");
    process.exit(2);
  }

  const chunkSize = 65536;
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = nbytes;

  while (remaining > 0) {
    const target = Math.min(chunkSize, remaining);
    const slice = target === chunkSize ? buf : Buffer.allocUnsafe(target);
    rng.nextBytes(slice);
    await writeChunk(slice);
    remaining -= target;
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
