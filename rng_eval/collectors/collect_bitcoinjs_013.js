/**
 * Authentic raw-byte collector for actual `bitcoinjs-lib@0.1.3`.
 *
 * Loads the shipped `build/bitcoinjs-min.js` bundle inside a V8 context (with standard
 * non-NS4 browser globals, matching the Randstorm execution environment) and repeatedly
 * invokes `new Bitcoin.ECKey()` to extract the 32-byte secp256k1 private key generated
 * via `Bitcoin.ECDSA.getBigRandom(n)` -> `jsbn` `SecureRandom` (Arcfour seeded from
 * `Math.random()` + `Date.getTime()`).
 *
 * Usage: node collect_bitcoinjs_013.js <nbytes>
 */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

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
    console.error("Usage: node collect_bitcoinjs_013.js <nbytes>");
    process.exit(2);
  }

  const bundlePath = path.join(
    process.cwd(),
    "node_modules",
    "bitcoinjs-lib",
    "build",
    "bitcoinjs-min.js"
  );
  const code = fs.readFileSync(bundlePath, "utf8");
  const sandbox = {
    window: {},
    navigator: { appName: "Netscape", appVersion: "5.0" },
    console,
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox, { filename: bundlePath });

  const chunkSize = 65536;
  const buf = Buffer.allocUnsafe(chunkSize);
  let remaining = nbytes;

  while (remaining > 0) {
    const target = Math.min(chunkSize, remaining);
    let offset = 0;
    while (offset < target) {
      const key = new sandbox.Bitcoin.ECKey();
      const hex = key.priv.toString(16).padStart(64, "0");
      const raw = Buffer.from(hex, "hex");
      const take = Math.min(raw.length, target - offset);
      raw.copy(buf, offset, 0, take);
      offset += take;
    }
    await writeChunk(target === chunkSize ? buf : buf.subarray(0, target));
    remaining -= target;
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
