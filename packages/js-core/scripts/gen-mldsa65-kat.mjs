// Generates spec/mldsa65-kat.json from the OpenSSL CLI (3.5+), the reference implementation used to
// check the JS and PHP ML-DSA-65 code. Every value in the file comes from OpenSSL, not from ZubQuant.
//
//   OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl node packages/js-core/scripts/gen-mldsa65-kat.mjs
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const OSSL = process.env.OPENSSL ?? 'openssl';
const out = resolve(dirname(fileURLToPath(import.meta.url)), '../../../spec/mldsa65-kat.json');
const dir = mkdtempSync(join(tmpdir(), 'mldsa65-kat-'));
const run = (args) => execFileSync(OSSL, args, { stdio: ['ignore', 'pipe', 'pipe'] });
const sha3 = (b) => createHash('sha3-256').update(b).digest('hex');

function textHex(text, label) {
  const m = text.match(new RegExp(`^${label}:\\n((?:\\s+[0-9a-f:]+\\n)+)`, 'm'));
  if (!m) throw new Error(`OpenSSL output has no ${label}`);
  return Buffer.from(m[1].replace(/[\s:]/g, ''), 'hex');
}

function verifies(key, msgFile, sig, ctxOpt) {
  const sigFile = join(dir, 'verify.sig');
  writeFileSync(sigFile, sig);
  try {
    run(['pkeyutl', '-verify', '-inkey', key, '-rawin', '-in', msgFile, '-sigfile', sigFile, ...ctxOpt]);
    return true;
  } catch {
    return false;
  }
}

const vectors = [];
try {
  for (let n = 0; n < 12; n++) {
    const xi = randomBytes(32);
    const msg = randomBytes(1 + ((n * 97) % 400));
    const ctx = n % 3 === 0 ? Buffer.alloc(0) : randomBytes(n % 3 === 1 ? 7 : 255);
    const ctxOpt = ctx.length ? ['-pkeyopt', `hexcontext-string:${ctx.toString('hex')}`] : [];
    const key = join(dir, 'key.pem');
    const msgFile = join(dir, 'msg.bin');
    const sigFile = join(dir, 'sig.bin');
    writeFileSync(msgFile, msg);

    run(['genpkey', '-algorithm', 'ML-DSA-65', '-pkeyopt', `hexseed:${xi.toString('hex')}`, '-out', key]);
    const text = run(['pkey', '-in', key, '-text', '-noout']).toString();
    const pk = textHex(text, 'pub');
    const sk = textHex(text, 'priv');

    run(['pkeyutl', '-sign', '-inkey', key, '-rawin', '-in', msgFile, '-out', sigFile, '-pkeyopt', 'deterministic:1', ...ctxOpt]);
    const sigDet = readFileSync(sigFile);
    run(['pkeyutl', '-sign', '-inkey', key, '-rawin', '-in', msgFile, '-out', sigFile, ...ctxOpt]);
    const sigHedged = readFileSync(sigFile);

    // Malformed variants of the hedged signature as one-byte patches (offset, new value) or a
    // truncation, each with OpenSSL's verdict.
    const variants = [];
    const patch = (name, offset, value) => {
      const s = Buffer.from(sigHedged);
      s[offset] = value;
      variants.push({ name, offset, value, valid: verifies(key, msgFile, s, ctxOpt) });
    };
    patch('ctilde-bit', n % 48, sigHedged[n % 48] ^ 1);
    const zOff = 48 + ((n * 211) % 3200);
    patch('z-bit', zOff, sigHedged[zOff] ^ (1 << (n % 8)));
    patch('hint-count-over-omega', 3248 + 55 + 5, 56);
    patch('hint-count-decreasing', 3248 + 55, sigHedged[3248 + 55 + 1] + 1);
    patch('hint-padding-nonzero', 3248 + 54, sigHedged[3248 + 54] ^ 0xff);
    variants.push({ name: 'truncated', truncate: 3308, valid: verifies(key, msgFile, sigHedged.subarray(0, 3308), ctxOpt) });

    vectors.push({
      xi: xi.toString('hex'),
      msg: msg.toString('hex'),
      ctx: ctx.toString('hex'),
      pkSha3: sha3(pk),
      skSha3: sha3(sk),
      sigDeterministicSha3: sha3(sigDet),
      pk: n < 2 ? pk.toString('hex') : undefined,
      sigHedged: sigHedged.toString('hex'),
      variants,
    });
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

writeFileSync(out, `${JSON.stringify({
  description: 'ML-DSA-65 (FIPS 204, pure, external interface) reference values produced by the OpenSSL CLI. Hashes are SHA3-256 of the raw bytes; pk/sk/sig byte layouts follow FIPS 204 pkEncode/skEncode/sigEncode.',
  generator: `packages/js-core/scripts/gen-mldsa65-kat.mjs with ${run(['version']).toString().trim()}`,
  vectors,
}, null, 1)}\n`);
console.log(`wrote ${vectors.length} vectors to ${out}`);
