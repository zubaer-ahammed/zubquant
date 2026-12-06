/**
 * NIST FIPS 204 ML-DSA-65 (Module-Lattice-Based Digital Signature Standard), pure ML-DSA.
 * Parameter set ML-DSA-65: q = 8380417, n = 256, d = 13, tau = 49, lambda = 192,
 * gamma1 = 2^19, gamma2 = (q - 1) / 32, (k, l) = (6, 5), eta = 4, beta = 196, omega = 55.
 * Public key 1952 bytes, expanded secret key 4032 bytes, signature 3309 bytes.
 *
 * Follows FIPS 204 Algorithms 1-3 and 6-8 with their helper algorithms. Signing is hedged by
 * default (fresh 32-byte rnd), and deterministic signing (rnd = 0^32) is available as an option.
 * Bit-for-bit identical to the PHP class Zubaer\ZubQuant\MLDsa65.
 */

import { createShake128, createShake256, shake256 } from './keccak.js';

const Q = 8380417;
const N = 256;
const D = 13;
const TAU = 49;
const CTILDE_BYTES = 48; // lambda / 4
const GAMMA1 = 1 << 19;
const GAMMA2 = (Q - 1) / 32; // 261888
const K = 6;
const L = 5;
const ETA = 4;
const BETA = 196; // tau * eta
const OMEGA = 55;
const HALF_Q = (Q - 1) / 2;
const N_INV = 8347681; // 256^-1 mod q

export const MLDSA65_SEED_BYTES = 32;
export const MLDSA65_PUBLIC_KEY_BYTES = 32 + K * 320; // 1952
export const MLDSA65_SECRET_KEY_BYTES = 32 + 32 + 64 + (L + K) * 128 + K * 416; // 4032
export const MLDSA65_SIGNATURE_BYTES = CTILDE_BYTES + L * 640 + OMEGA + K; // 3309

// zetas[k] = 1753^BitRev8(k) mod q (FIPS 204 Appendix B).
const ZETAS = (() => {
  const z = new Int32Array(N);
  const pow = (b, e) => {
    let r = 1;
    let x = b;
    while (e > 0) {
      if (e & 1) r = (r * x) % Q;
      x = (x * x) % Q;
      e >>= 1;
    }
    return r;
  };
  for (let k = 0; k < N; k++) {
    let r = 0;
    for (let b = 0; b < 8; b++) r |= ((k >> b) & 1) << (7 - b);
    z[k] = pow(1753, r);
  }
  return z;
})();

function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ---------------------------------------------------------------- NTT (Alg. 41, 42)

function ntt(input) {
  const a = Int32Array.from(input);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = (z * a[j + len]) % Q;
        const d = a[j] - t;
        a[j + len] = d < 0 ? d + Q : d;
        const s = a[j] + t;
        a[j] = s >= Q ? s - Q : s;
      }
    }
  }
  return a;
}

function invNtt(input) {
  const a = Int32Array.from(input);
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = Q - ZETAS[--m];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        const u = a[j + len];
        const s = t + u;
        a[j] = s >= Q ? s - Q : s;
        const d = t - u;
        a[j + len] = (z * (d < 0 ? d + Q : d)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) a[j] = (N_INV * a[j]) % Q;
  return a;
}

function pointwise(a, b) {
  const r = new Int32Array(N);
  for (let i = 0; i < N; i++) r[i] = (a[i] * b[i]) % Q;
  return r;
}

/** w[i] = sum_j M[i][j] o v[j] in the NTT domain, then back to normal form. */
function matVecNtt(M, vHat) {
  const out = [];
  for (let i = 0; i < M.length; i++) {
    const acc = new Int32Array(N);
    for (let j = 0; j < vHat.length; j++) {
      const a = M[i][j];
      const v = vHat[j];
      for (let x = 0; x < N; x++) acc[x] = (acc[x] + a[x] * v[x]) % Q;
    }
    out.push(invNtt(acc));
  }
  return out;
}

function addQ(a, b) {
  const r = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const s = a[i] + b[i];
    r[i] = s >= Q ? s - Q : s;
  }
  return r;
}

function subQ(a, b) {
  const r = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const d = a[i] - b[i];
    r[i] = d < 0 ? d + Q : d;
  }
  return r;
}

function center(v) {
  return v > HALF_Q ? v - Q : v;
}

function toModQ(v) {
  return v < 0 ? v + Q : v;
}

function infNorm(poly) {
  let m = 0;
  for (let i = 0; i < N; i++) {
    const v = poly[i] > HALF_Q ? Q - poly[i] : poly[i];
    if (v > m) m = v;
  }
  return m;
}

// ---------------------------------------------------------------- Sampling (Alg. 29-34)

function rejNttPoly(seed34) {
  const xof = createShake128().absorb(seed34);
  const a = new Int32Array(N);
  let j = 0;
  while (j < N) {
    const buf = xof.squeeze(168);
    for (let i = 0; i < 168 && j < N; i += 3) {
      const v = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7f) << 16);
      if (v < Q) a[j++] = v;
    }
  }
  return a;
}

function rejBoundedPoly(seed66) {
  const xof = createShake256().absorb(seed66);
  const a = new Int32Array(N);
  let j = 0;
  while (j < N) {
    const buf = xof.squeeze(136);
    for (let i = 0; i < 136 && j < N; i++) {
      const z0 = buf[i] & 0x0f;
      const z1 = buf[i] >> 4;
      if (z0 < 9) a[j++] = toModQ(ETA - z0);
      if (z1 < 9 && j < N) a[j++] = toModQ(ETA - z1);
    }
  }
  return a;
}

function expandA(rho) {
  const A = [];
  for (let r = 0; r < K; r++) {
    const row = [];
    for (let s = 0; s < L; s++) row.push(rejNttPoly(concatBytes(rho, [s, r])));
    A.push(row);
  }
  return A;
}

function expandS(rhoPrime) {
  const s1 = [];
  const s2 = [];
  for (let r = 0; r < L; r++) s1.push(rejBoundedPoly(concatBytes(rhoPrime, [r & 0xff, r >> 8])));
  for (let r = 0; r < K; r++) {
    const n = r + L;
    s2.push(rejBoundedPoly(concatBytes(rhoPrime, [n & 0xff, n >> 8])));
  }
  return { s1, s2 };
}

function expandMask(rhoPP, kappa) {
  const y = [];
  for (let r = 0; r < L; r++) {
    const n = kappa + r;
    const v = shake256(concatBytes(rhoPP, [n & 0xff, (n >> 8) & 0xff]), 640);
    const vals = unpackBits(v, 0, 20);
    const p = new Int32Array(N);
    for (let i = 0; i < N; i++) p[i] = toModQ(GAMMA1 - vals[i]);
    y.push(p);
  }
  return y;
}

function sampleInBall(cTilde) {
  const xof = createShake256().absorb(cTilde);
  let buf = xof.squeeze(136);
  const signs = buf.slice(0, 8);
  let pos = 8;
  const c = new Int32Array(N);
  for (let i = N - TAU; i < N; i++) {
    let j;
    do {
      if (pos === 136) {
        buf = xof.squeeze(136);
        pos = 0;
      }
      j = buf[pos++];
    } while (j > i);
    c[i] = c[j];
    const k = i + TAU - N;
    c[j] = (signs[k >> 3] >> (k & 7)) & 1 ? Q - 1 : 1;
  }
  return c;
}

// ---------------------------------------------------------------- Rounding (Alg. 35-40)

function power2Round(r) {
  let r0 = r & ((1 << D) - 1);
  if (r0 > 1 << (D - 1)) r0 -= 1 << D;
  return [(r - r0) >> D, r0];
}

function decompose(r) {
  let r0 = r % (2 * GAMMA2);
  if (r0 > GAMMA2) r0 -= 2 * GAMMA2;
  if (r - r0 === Q - 1) return [0, r0 - 1];
  return [(r - r0) / (2 * GAMMA2), r0];
}

function highBits(r) {
  return decompose(r)[0];
}

function useHint(h, r) {
  const [r1, r0] = decompose(r);
  if (h === 0) return r1;
  return r0 > 0 ? (r1 + 1) & 15 : (r1 + 15) & 15;
}

// ---------------------------------------------------------------- Encoding (Alg. 16-28)

/** Packs 256 non-negative integers of `bits` bits each, little-endian bit order. */
function packBits(vals, bits) {
  const out = new Uint8Array((N * bits) / 8);
  let acc = 0;
  let accBits = 0;
  let o = 0;
  for (let i = 0; i < N; i++) {
    acc |= vals[i] << accBits;
    accBits += bits;
    while (accBits >= 8) {
      out[o++] = acc & 0xff;
      acc >>>= 8;
      accBits -= 8;
    }
  }
  return out;
}

function unpackBits(bytes, offset, bits) {
  const vals = new Int32Array(N);
  const mask = (1 << bits) - 1;
  let acc = 0;
  let accBits = 0;
  let o = offset;
  for (let i = 0; i < N; i++) {
    while (accBits < bits) {
      acc |= bytes[o++] << accBits;
      accBits += 8;
    }
    vals[i] = acc & mask;
    acc >>>= bits;
    accBits -= bits;
  }
  return vals;
}

/** BitPack(w, a, b): packs b - w_i for centred coefficients. */
function packCentered(poly, b, bits) {
  const vals = new Int32Array(N);
  for (let i = 0; i < N; i++) vals[i] = b - center(poly[i]);
  return packBits(vals, bits);
}

function unpackCentered(bytes, offset, b, bits) {
  const vals = unpackBits(bytes, offset, bits);
  const p = new Int32Array(N);
  for (let i = 0; i < N; i++) p[i] = toModQ(b - vals[i]);
  return p;
}

function w1Encode(w1) {
  return concatBytes(...w1.map((p) => packBits(p, 4)));
}

function hintBitPack(h) {
  const y = new Uint8Array(OMEGA + K);
  let index = 0;
  for (let i = 0; i < K; i++) {
    for (let j = 0; j < N; j++) {
      if (h[i][j] !== 0) y[index++] = j;
    }
    y[OMEGA + i] = index;
  }
  return y;
}

function hintBitUnpack(y) {
  const h = [];
  let index = 0;
  for (let i = 0; i < K; i++) {
    const hi = new Uint8Array(N);
    const end = y[OMEGA + i];
    if (end < index || end > OMEGA) return null;
    const first = index;
    while (index < end) {
      if (index > first && y[index - 1] >= y[index]) return null;
      hi[y[index]] = 1;
      index++;
    }
    h.push(hi);
  }
  for (let i = index; i < OMEGA; i++) {
    if (y[i] !== 0) return null;
  }
  return h;
}

function skDecode(sk) {
  const rho = sk.slice(0, 32);
  const key = sk.slice(32, 64);
  const tr = sk.slice(64, 128);
  let off = 128;
  const s1 = [];
  const s2 = [];
  const t0 = [];
  for (let i = 0; i < L; i++, off += 128) s1.push(unpackCentered(sk, off, ETA, 4));
  for (let i = 0; i < K; i++, off += 128) s2.push(unpackCentered(sk, off, ETA, 4));
  for (let i = 0; i < K; i++, off += 416) t0.push(unpackCentered(sk, off, 1 << (D - 1), 13));
  return { rho, key, tr, s1, s2, t0 };
}

// ---------------------------------------------------------------- Internal algorithms (Alg. 6-8)

/** FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi). Returns { pk, sk }. */
export function mldsaKeyGenInternal(xi) {
  if (!(xi instanceof Uint8Array) || xi.length !== 32) {
    throw new Error('ML-DSA-65 key generation seed must be 32 bytes');
  }
  const h = shake256(concatBytes(xi, [K, L]), 128);
  const rho = h.slice(0, 32);
  const rhoPrime = h.slice(32, 96);
  const key = h.slice(96, 128);

  const A = expandA(rho);
  const { s1, s2 } = expandS(rhoPrime);
  const As1 = matVecNtt(A, s1.map(ntt));

  const t1 = [];
  const t0 = [];
  for (let i = 0; i < K; i++) {
    const t = addQ(As1[i], s2[i]);
    const p1 = new Int32Array(N);
    const p0 = new Int32Array(N);
    for (let x = 0; x < N; x++) {
      const [a1, a0] = power2Round(t[x]);
      p1[x] = a1;
      p0[x] = toModQ(a0);
    }
    t1.push(p1);
    t0.push(p0);
  }

  const pk = concatBytes(rho, ...t1.map((p) => packBits(p, 10)));
  const tr = shake256(pk, 64);
  const sk = concatBytes(
    rho,
    key,
    tr,
    ...s1.map((p) => packCentered(p, ETA, 4)),
    ...s2.map((p) => packCentered(p, ETA, 4)),
    ...t0.map((p) => packCentered(p, 1 << (D - 1), 13))
  );
  return { pk, sk };
}

/** FIPS 204 Algorithm 7: ML-DSA.Sign_internal(sk, M', rnd). */
export function mldsaSignInternal(sk, mPrime, rnd) {
  if (!(sk instanceof Uint8Array) || sk.length !== MLDSA65_SECRET_KEY_BYTES) {
    throw new Error('ML-DSA-65 secret key must be 4032 bytes');
  }
  if (!(rnd instanceof Uint8Array) || rnd.length !== 32) {
    throw new Error('ML-DSA-65 signing randomness must be 32 bytes');
  }
  const { rho, key, tr, s1, s2, t0 } = skDecode(sk);
  const s1Hat = s1.map(ntt);
  const s2Hat = s2.map(ntt);
  const t0Hat = t0.map(ntt);
  const A = expandA(rho);
  const mu = shake256(concatBytes(tr, mPrime), 64);
  const rhoPP = shake256(concatBytes(key, rnd, mu), 64);

  for (let kappa = 0; kappa < 0x10000 - L; kappa += L) {
    const y = expandMask(rhoPP, kappa);
    const w = matVecNtt(A, y.map(ntt));
    const w1 = w.map((p) => {
      const o = new Int32Array(N);
      for (let x = 0; x < N; x++) o[x] = highBits(p[x]);
      return o;
    });
    const cTilde = shake256(concatBytes(mu, w1Encode(w1)), CTILDE_BYTES);
    const cHat = ntt(sampleInBall(cTilde));

    const z = [];
    let ok = true;
    for (let j = 0; j < L && ok; j++) {
      z[j] = addQ(y[j], invNtt(pointwise(cHat, s1Hat[j])));
      if (infNorm(z[j]) >= GAMMA1 - BETA) ok = false;
    }
    if (!ok) continue;

    const wMinusCs2 = [];
    for (let i = 0; i < K && ok; i++) {
      wMinusCs2[i] = subQ(w[i], invNtt(pointwise(cHat, s2Hat[i])));
      for (let x = 0; x < N; x++) {
        const r0 = decompose(wMinusCs2[i][x])[1];
        if (r0 >= GAMMA2 - BETA || r0 <= -(GAMMA2 - BETA)) {
          ok = false;
          break;
        }
      }
    }
    if (!ok) continue;

    const h = [];
    let ones = 0;
    for (let i = 0; i < K && ok; i++) {
      const ct0 = invNtt(pointwise(cHat, t0Hat[i]));
      if (infNorm(ct0) >= GAMMA2) {
        ok = false;
        break;
      }
      // MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2)
      const hi = new Uint8Array(N);
      const r = addQ(wMinusCs2[i], ct0);
      for (let x = 0; x < N; x++) {
        if (highBits(r[x]) !== highBits(wMinusCs2[i][x])) {
          hi[x] = 1;
          ones++;
        }
      }
      h.push(hi);
    }
    if (!ok || ones > OMEGA) continue;

    return concatBytes(cTilde, ...z.map((p) => packCentered(p, GAMMA1, 20)), hintBitPack(h));
  }
  throw new Error('ML-DSA-65 signing exceeded the counter range');
}

/** FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, M', sigma). */
export function mldsaVerifyInternal(pk, mPrime, sig) {
  if (!(pk instanceof Uint8Array) || !(sig instanceof Uint8Array)) return false;
  if (pk.length !== MLDSA65_PUBLIC_KEY_BYTES || sig.length !== MLDSA65_SIGNATURE_BYTES) return false;

  const rho = pk.slice(0, 32);
  const t1 = [];
  for (let i = 0; i < K; i++) t1.push(unpackBits(pk, 32 + i * 320, 10));

  const cTilde = sig.slice(0, CTILDE_BYTES);
  const z = [];
  for (let j = 0; j < L; j++) z.push(unpackCentered(sig, CTILDE_BYTES + j * 640, GAMMA1, 20));
  const h = hintBitUnpack(sig.subarray(CTILDE_BYTES + L * 640));
  if (h === null) return false;
  for (let j = 0; j < L; j++) {
    if (infNorm(z[j]) >= GAMMA1 - BETA) return false;
  }

  const A = expandA(rho);
  const tr = shake256(pk, 64);
  const mu = shake256(concatBytes(tr, mPrime), 64);
  const cHat = ntt(sampleInBall(cTilde));
  const Az = matVecNtt(A, z.map(ntt));

  const w1 = [];
  for (let i = 0; i < K; i++) {
    const t1Scaled = new Int32Array(N);
    for (let x = 0; x < N; x++) t1Scaled[x] = t1[i][x] << D;
    const ct1 = invNtt(pointwise(cHat, ntt(t1Scaled)));
    const wApprox = subQ(Az[i], ct1);
    const o = new Int32Array(N);
    for (let x = 0; x < N; x++) o[x] = useHint(h[i][x], wApprox[x]);
    w1.push(o);
  }
  const cTilde2 = shake256(concatBytes(mu, w1Encode(w1)), CTILDE_BYTES);
  let diff = 0;
  for (let i = 0; i < CTILDE_BYTES; i++) diff |= cTilde[i] ^ cTilde2[i];
  return diff === 0;
}

// ---------------------------------------------------------------- External API (Alg. 1-3)

function formatMessage(messageBytes, context) {
  const ctx = context ?? new Uint8Array(0);
  if (!(ctx instanceof Uint8Array) || ctx.length > 255) {
    throw new Error('ML-DSA-65 context must be a Uint8Array of at most 255 bytes');
  }
  return concatBytes([0, ctx.length], ctx, messageBytes);
}

function randomRnd() {
  const out = new Uint8Array(32);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * FIPS 204 Algorithm 1: ML-DSA.KeyGen from a 32-byte seed xi.
 * The signing key is the seed itself (the compact form); the expanded secret key is derived on demand.
 */
export function mldsaKeyGen(seed32) {
  const { pk } = mldsaKeyGenInternal(seed32);
  return { verifyKey: pk, signingKey: new Uint8Array(seed32) };
}

/**
 * FIPS 204 Algorithm 2: ML-DSA.Sign with the seed-form signing key.
 * options.context: Uint8Array (<= 255 bytes, default empty).
 * options.deterministic: true for rnd = 0^32 (default: hedged with fresh randomness).
 */
export function mldsaSign(signingSeed32, messageBytes, options = {}) {
  const { sk } = mldsaKeyGenInternal(signingSeed32);
  const rnd = options.deterministic ? new Uint8Array(32) : randomRnd();
  return mldsaSignInternal(sk, formatMessage(messageBytes, options.context), rnd);
}

/** FIPS 204 Algorithm 3: ML-DSA.Verify. options.context as for mldsaSign. */
export function mldsaVerify(verifyKey, messageBytes, sigBytes, options = {}) {
  let mPrime;
  try {
    mPrime = formatMessage(messageBytes, options.context);
  } catch {
    return false;
  }
  return mldsaVerifyInternal(verifyKey, mPrime, sigBytes);
}
