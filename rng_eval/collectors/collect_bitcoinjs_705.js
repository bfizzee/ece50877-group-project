/**
 * Authentic raw-byte collector for actual `bitcoinjs-lib@7.0.5` (+ official `ecpair` companion).
 *
 * Initializes `bitcoinjs-lib` with `tiny-secp256k1` (`bitcoin.initEccLib(ecc)`) and invokes
 * `ECPairFactory(ecc).makeRandom().privateKey` (32 bytes per key via `randombytes` / OS CSPRNG),
 * the official modern counterpart to `new Bitcoin.ECKey()` in `bitcoinjs-lib` 0.1.3.
 *
 * Usage: node collect_bitcoinjs_705.js <nbytes>
 */
"use strict";

const path = require("path");
const { createRequire } = require("module");

const targetRequire = createRequire(path.join(process.cwd(), "package.json"));
const bitcoin = targetRequire("bitcoinjs-lib");
const ecc = targetRequire("tiny-secp256k1");
const { ECPairFactory } = targetRequire("ecpair");

bitcoin.initEccLib(ecc);
const ECPair = ECPairFactory(ecc);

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
    console.error("Usage: node collect_bitcoinjs_705.js <nbytes>");
    process.exit(2);
  }

  const chunkSize = 65536;
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = nbytes;

  while (remaining > 0) {
    const target = Math.min(chunkSize, remaining);
    let offset = 0;
    while (offset < target) {
      const kp = ECPair.makeRandom();
      const raw = kp.privateKey;
      const take = Math.min(raw.length, target - offset);
      buf.set(take === raw.length ? raw : raw.subarray(0, take), offset);
      offset += take;
    }
    await writeChunk(target === chunkSize ? buf : buf.subarray(0, target));
    remaining -= target;
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
