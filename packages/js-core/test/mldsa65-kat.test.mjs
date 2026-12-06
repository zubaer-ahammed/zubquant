// ML-DSA-65 (FIPS 204) against reference values produced by OpenSSL (spec/mldsa65-kat.json).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  mldsaKeyGen,
  mldsaKeyGenInternal,
  mldsaSign,
  mldsaVerify,
  MLDSA65_SIGNATURE_BYTES
} from '../src/mldsa65.js';

const kat = JSON.parse(readFileSync(new URL('../../../spec/mldsa65-kat.json', import.meta.url), 'utf8'));
const hex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const sha3 = (b) => createHash('sha3-256').update(b).digest('hex');

test('ML-DSA-65 matches OpenSSL reference values (keygen, deterministic sign, verify, malformed signatures)', () => {
  assert.ok(kat.vectors.length > 0);
  kat.vectors.forEach((v, n) => {
    const xi = hex(v.xi);
    const msg = hex(v.msg);
    const context = hex(v.ctx);

    const { pk, sk } = mldsaKeyGenInternal(xi);
    assert.equal(sha3(pk), v.pkSha3, `vector ${n}: public key`);
    assert.equal(sha3(sk), v.skSha3, `vector ${n}: expanded secret key`);
    if (v.pk) assert.equal(Buffer.from(pk).toString('hex'), v.pk, `vector ${n}: public key bytes`);
    assert.deepEqual(mldsaKeyGen(xi).verifyKey, pk);

    const det = mldsaSign(xi, msg, { context, deterministic: true });
    assert.equal(sha3(det), v.sigDeterministicSha3, `vector ${n}: deterministic signature`);

    const hedged = hex(v.sigHedged);
    assert.equal(mldsaVerify(pk, msg, hedged, { context }), true, `vector ${n}: OpenSSL signature verifies`);
    assert.equal(mldsaVerify(pk, Buffer.concat([msg, Buffer.of(0)]), hedged, { context }), false);
    assert.equal(mldsaVerify(pk, msg, hedged, { context: Buffer.concat([context, Buffer.from('x')]) }), false);

    for (const variant of v.variants) {
      let bad;
      if (variant.truncate !== undefined) {
        bad = hedged.slice(0, variant.truncate);
      } else {
        bad = Uint8Array.from(hedged);
        bad[variant.offset] = variant.value;
      }
      assert.equal(mldsaVerify(pk, msg, bad, { context }), variant.valid, `vector ${n}: ${variant.name}`);
    }

    if (n < 3) {
      const own = mldsaSign(xi, msg, { context });
      assert.equal(own.length, MLDSA65_SIGNATURE_BYTES);
      assert.equal(mldsaVerify(pk, msg, own, { context }), true);
    }
  });
});
