<?php

declare(strict_types=1);

namespace Zubaer\ZubQuant;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use InvalidArgumentException;
use RuntimeException;

/**
 * NIST FIPS 204 ML-DSA-65 (Module-Lattice-Based Digital Signature Standard), pure ML-DSA.
 *
 * Parameter set ML-DSA-65: q = 8380417, n = 256, d = 13, tau = 49, lambda = 192,
 * gamma1 = 2^19, gamma2 = (q - 1) / 32, (k, l) = (6, 5), eta = 4, beta = 196, omega = 55.
 * Public key 1952 bytes, expanded secret key 4032 bytes, signature 3309 bytes.
 *
 * Follows FIPS 204 Algorithms 1-3 and 6-8 with their helper algorithms. Signing is hedged by
 * default (fresh 32-byte rnd), and deterministic signing (rnd = 0^32) is available as an option.
 * Bit-for-bit identical to packages/js-core/src/mldsa65.js.
 */
final class MLDsa65
{
    public const SEED_BYTES = 32;
    public const PUBLIC_KEY_BYTES = 1952;
    public const SECRET_KEY_BYTES = 4032;
    public const SIGNATURE_BYTES = 3309;

    private const Q = 8380417;
    private const N = 256;
    private const D = 13;
    private const TAU = 49;
    private const CTILDE_BYTES = 48;
    private const GAMMA1 = 524288;
    private const GAMMA2 = 261888;
    private const K = 6;
    private const L = 5;
    private const ETA = 4;
    private const BETA = 196;
    private const OMEGA = 55;
    private const HALF_Q = 4190208;
    private const N_INV = 8347681;

    /** @var int[]|null */
    private static ?array $zetas = null;

    /**
     * @return int[]
     */
    private static function zetas(): array
    {
        if (self::$zetas === null) {
            $z = [];
            for ($k = 0; $k < self::N; $k++) {
                $r = 0;
                for ($b = 0; $b < 8; $b++) {
                    $r |= (($k >> $b) & 1) << (7 - $b);
                }
                $acc = 1;
                $x = 1753;
                $e = $r;
                while ($e > 0) {
                    if ($e & 1) {
                        $acc = ($acc * $x) % self::Q;
                    }
                    $x = ($x * $x) % self::Q;
                    $e >>= 1;
                }
                $z[$k] = $acc;
            }
            self::$zetas = $z;
        }
        return self::$zetas;
    }

    /**
     * @return int[]
     */
    private static function bytes(string $s): array
    {
        return $s === '' ? [] : array_values(unpack('C*', $s));
    }

    // ------------------------------------------------------------ NTT (Alg. 41, 42)

    /**
     * @param int[] $a
     * @return int[]
     */
    private static function ntt(array $a): array
    {
        $zetas = self::zetas();
        $q = self::Q;
        $m = 0;
        for ($len = 128; $len >= 1; $len >>= 1) {
            for ($start = 0; $start < 256; $start += 2 * $len) {
                $z = $zetas[++$m];
                $end = $start + $len;
                for ($j = $start; $j < $end; $j++) {
                    $t = ($z * $a[$j + $len]) % $q;
                    $d = $a[$j] - $t;
                    $a[$j + $len] = $d < 0 ? $d + $q : $d;
                    $s = $a[$j] + $t;
                    $a[$j] = $s >= $q ? $s - $q : $s;
                }
            }
        }
        return $a;
    }

    /**
     * @param int[] $a
     * @return int[]
     */
    private static function invNtt(array $a): array
    {
        $zetas = self::zetas();
        $q = self::Q;
        $m = 256;
        for ($len = 1; $len < 256; $len <<= 1) {
            for ($start = 0; $start < 256; $start += 2 * $len) {
                $z = $q - $zetas[--$m];
                $end = $start + $len;
                for ($j = $start; $j < $end; $j++) {
                    $t = $a[$j];
                    $u = $a[$j + $len];
                    $s = $t + $u;
                    $a[$j] = $s >= $q ? $s - $q : $s;
                    $d = $t - $u;
                    $a[$j + $len] = ($z * ($d < 0 ? $d + $q : $d)) % $q;
                }
            }
        }
        for ($j = 0; $j < 256; $j++) {
            $a[$j] = (self::N_INV * $a[$j]) % $q;
        }
        return $a;
    }

    /**
     * @param int[] $a
     * @param int[] $b
     * @return int[]
     */
    private static function pointwise(array $a, array $b): array
    {
        $r = [];
        for ($i = 0; $i < 256; $i++) {
            $r[$i] = ($a[$i] * $b[$i]) % self::Q;
        }
        return $r;
    }

    /**
     * @param array<int, array<int, int[]>> $M
     * @param array<int, int[]> $vHat
     * @return array<int, int[]>
     */
    private static function matVecNtt(array $M, array $vHat): array
    {
        $q = self::Q;
        $out = [];
        foreach ($M as $i => $row) {
            $acc = array_fill(0, 256, 0);
            foreach ($vHat as $j => $v) {
                $a = $row[$j];
                for ($x = 0; $x < 256; $x++) {
                    $acc[$x] += $a[$x] * $v[$x];
                }
            }
            // At most 5 products below 2^46 each: the sum fits a 64-bit integer.
            for ($x = 0; $x < 256; $x++) {
                $acc[$x] %= $q;
            }
            $out[$i] = self::invNtt($acc);
        }
        return $out;
    }

    /**
     * @param int[] $a
     * @param int[] $b
     * @return int[]
     */
    private static function addQ(array $a, array $b): array
    {
        $r = [];
        for ($i = 0; $i < 256; $i++) {
            $s = $a[$i] + $b[$i];
            $r[$i] = $s >= self::Q ? $s - self::Q : $s;
        }
        return $r;
    }

    /**
     * @param int[] $a
     * @param int[] $b
     * @return int[]
     */
    private static function subQ(array $a, array $b): array
    {
        $r = [];
        for ($i = 0; $i < 256; $i++) {
            $d = $a[$i] - $b[$i];
            $r[$i] = $d < 0 ? $d + self::Q : $d;
        }
        return $r;
    }

    private static function center(int $v): int
    {
        return $v > self::HALF_Q ? $v - self::Q : $v;
    }

    private static function toModQ(int $v): int
    {
        return $v < 0 ? $v + self::Q : $v;
    }

    /**
     * @param int[] $poly
     */
    private static function infNorm(array $poly): int
    {
        $m = 0;
        foreach ($poly as $c) {
            $v = $c > self::HALF_Q ? self::Q - $c : $c;
            if ($v > $m) {
                $m = $v;
            }
        }
        return $m;
    }

    // ------------------------------------------------------------ Sampling (Alg. 29-34)

    /**
     * @return int[]
     */
    private static function rejNttPoly(string $seed34): array
    {
        $xof = (new Keccak(168, 0x1f))->absorb($seed34);
        $a = [];
        $j = 0;
        while ($j < 256) {
            $buf = self::bytes($xof->squeeze(168));
            for ($i = 0; $i < 168 && $j < 256; $i += 3) {
                $v = $buf[$i] | ($buf[$i + 1] << 8) | (($buf[$i + 2] & 0x7f) << 16);
                if ($v < self::Q) {
                    $a[$j++] = $v;
                }
            }
        }
        return $a;
    }

    /**
     * @return int[]
     */
    private static function rejBoundedPoly(string $seed66): array
    {
        $xof = (new Keccak(136, 0x1f))->absorb($seed66);
        $a = [];
        $j = 0;
        while ($j < 256) {
            $buf = self::bytes($xof->squeeze(136));
            for ($i = 0; $i < 136 && $j < 256; $i++) {
                $z0 = $buf[$i] & 0x0f;
                $z1 = $buf[$i] >> 4;
                if ($z0 < 9) {
                    $a[$j++] = self::toModQ(self::ETA - $z0);
                }
                if ($z1 < 9 && $j < 256) {
                    $a[$j++] = self::toModQ(self::ETA - $z1);
                }
            }
        }
        return $a;
    }

    /**
     * @return array<int, array<int, int[]>>
     */
    private static function expandA(string $rho): array
    {
        $A = [];
        for ($r = 0; $r < self::K; $r++) {
            for ($s = 0; $s < self::L; $s++) {
                $A[$r][$s] = self::rejNttPoly($rho . chr($s) . chr($r));
            }
        }
        return $A;
    }

    /**
     * @return array{0: array<int, int[]>, 1: array<int, int[]>}
     */
    private static function expandS(string $rhoPrime): array
    {
        $s1 = [];
        $s2 = [];
        for ($r = 0; $r < self::L; $r++) {
            $s1[$r] = self::rejBoundedPoly($rhoPrime . chr($r & 0xff) . chr($r >> 8));
        }
        for ($r = 0; $r < self::K; $r++) {
            $n = $r + self::L;
            $s2[$r] = self::rejBoundedPoly($rhoPrime . chr($n & 0xff) . chr($n >> 8));
        }
        return [$s1, $s2];
    }

    /**
     * @return array<int, int[]>
     */
    private static function expandMask(string $rhoPP, int $kappa): array
    {
        $y = [];
        for ($r = 0; $r < self::L; $r++) {
            $n = $kappa + $r;
            $v = Keccak::shake256($rhoPP . chr($n & 0xff) . chr(($n >> 8) & 0xff), 640);
            $vals = self::unpackBits(self::bytes($v), 0, 20);
            $p = [];
            for ($i = 0; $i < 256; $i++) {
                $p[$i] = self::toModQ(self::GAMMA1 - $vals[$i]);
            }
            $y[$r] = $p;
        }
        return $y;
    }

    /**
     * @return int[]
     */
    private static function sampleInBall(string $cTilde): array
    {
        $xof = (new Keccak(136, 0x1f))->absorb($cTilde);
        $buf = self::bytes($xof->squeeze(136));
        $signs = array_slice($buf, 0, 8);
        $pos = 8;
        $c = array_fill(0, 256, 0);
        for ($i = 256 - self::TAU; $i < 256; $i++) {
            do {
                if ($pos === 136) {
                    $buf = self::bytes($xof->squeeze(136));
                    $pos = 0;
                }
                $j = $buf[$pos++];
            } while ($j > $i);
            $c[$i] = $c[$j];
            $k = $i + self::TAU - 256;
            $c[$j] = (($signs[$k >> 3] >> ($k & 7)) & 1) ? self::Q - 1 : 1;
        }
        return $c;
    }

    // ------------------------------------------------------------ Rounding (Alg. 35-40)

    /**
     * @return array{0: int, 1: int}
     */
    private static function power2Round(int $r): array
    {
        $r0 = $r & ((1 << self::D) - 1);
        if ($r0 > (1 << (self::D - 1))) {
            $r0 -= 1 << self::D;
        }
        return [($r - $r0) >> self::D, $r0];
    }

    /**
     * @return array{0: int, 1: int}
     */
    private static function decompose(int $r): array
    {
        $r0 = $r % (2 * self::GAMMA2);
        if ($r0 > self::GAMMA2) {
            $r0 -= 2 * self::GAMMA2;
        }
        if ($r - $r0 === self::Q - 1) {
            return [0, $r0 - 1];
        }
        return [intdiv($r - $r0, 2 * self::GAMMA2), $r0];
    }

    private static function highBits(int $r): int
    {
        return self::decompose($r)[0];
    }

    private static function useHint(int $h, int $r): int
    {
        [$r1, $r0] = self::decompose($r);
        if ($h === 0) {
            return $r1;
        }
        return $r0 > 0 ? ($r1 + 1) & 15 : ($r1 + 15) & 15;
    }

    // ------------------------------------------------------------ Encoding (Alg. 16-28)

    /**
     * Packs 256 non-negative integers of $bits bits each, little-endian bit order.
     *
     * @param int[] $vals
     */
    private static function packBits(array $vals, int $bits): string
    {
        $out = [];
        $acc = 0;
        $accBits = 0;
        for ($i = 0; $i < 256; $i++) {
            $acc |= $vals[$i] << $accBits;
            $accBits += $bits;
            while ($accBits >= 8) {
                $out[] = $acc & 0xff;
                $acc >>= 8;
                $accBits -= 8;
            }
        }
        return pack('C*', ...$out);
    }

    /**
     * @param int[] $bytes
     * @return int[]
     */
    private static function unpackBits(array $bytes, int $offset, int $bits): array
    {
        $vals = [];
        $mask = (1 << $bits) - 1;
        $acc = 0;
        $accBits = 0;
        $o = $offset;
        for ($i = 0; $i < 256; $i++) {
            while ($accBits < $bits) {
                $acc |= $bytes[$o++] << $accBits;
                $accBits += 8;
            }
            $vals[$i] = $acc & $mask;
            $acc >>= $bits;
            $accBits -= $bits;
        }
        return $vals;
    }

    /**
     * BitPack(w, a, b): packs b - w_i for centred coefficients.
     *
     * @param int[] $poly
     */
    private static function packCentered(array $poly, int $b, int $bits): string
    {
        $vals = [];
        for ($i = 0; $i < 256; $i++) {
            $vals[$i] = $b - self::center($poly[$i]);
        }
        return self::packBits($vals, $bits);
    }

    /**
     * @param int[] $bytes
     * @return int[]
     */
    private static function unpackCentered(array $bytes, int $offset, int $b, int $bits): array
    {
        $vals = self::unpackBits($bytes, $offset, $bits);
        $p = [];
        for ($i = 0; $i < 256; $i++) {
            $p[$i] = self::toModQ($b - $vals[$i]);
        }
        return $p;
    }

    /**
     * @param array<int, int[]> $w1
     */
    private static function w1Encode(array $w1): string
    {
        $out = '';
        foreach ($w1 as $p) {
            $out .= self::packBits($p, 4);
        }
        return $out;
    }

    /**
     * @param array<int, int[]> $h
     */
    private static function hintBitPack(array $h): string
    {
        $y = array_fill(0, self::OMEGA + self::K, 0);
        $index = 0;
        for ($i = 0; $i < self::K; $i++) {
            for ($j = 0; $j < 256; $j++) {
                if ($h[$i][$j] !== 0) {
                    $y[$index++] = $j;
                }
            }
            $y[self::OMEGA + $i] = $index;
        }
        return pack('C*', ...$y);
    }

    /**
     * @param int[] $y
     * @return array<int, int[]>|null
     */
    private static function hintBitUnpack(array $y): ?array
    {
        $h = [];
        $index = 0;
        for ($i = 0; $i < self::K; $i++) {
            $hi = array_fill(0, 256, 0);
            $end = $y[self::OMEGA + $i];
            if ($end < $index || $end > self::OMEGA) {
                return null;
            }
            $first = $index;
            while ($index < $end) {
                if ($index > $first && $y[$index - 1] >= $y[$index]) {
                    return null;
                }
                $hi[$y[$index]] = 1;
                $index++;
            }
            $h[$i] = $hi;
        }
        for ($i = $index; $i < self::OMEGA; $i++) {
            if ($y[$i] !== 0) {
                return null;
            }
        }
        return $h;
    }

    // ------------------------------------------------------------ Internal algorithms (Alg. 6-8)

    /**
     * FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi).
     *
     * @return array{pk: string, sk: string}
     */
    public static function keyGenInternal(string $xi): array
    {
        if (strlen($xi) !== 32) {
            throw new InvalidArgumentException('ML-DSA-65 key generation seed must be 32 bytes');
        }
        $h = Keccak::shake256($xi . chr(self::K) . chr(self::L), 128);
        $rho = substr($h, 0, 32);
        $rhoPrime = substr($h, 32, 64);
        $key = substr($h, 96, 32);

        $A = self::expandA($rho);
        [$s1, $s2] = self::expandS($rhoPrime);
        $As1 = self::matVecNtt($A, array_map([self::class, 'ntt'], $s1));

        $pk = $rho;
        $t0 = [];
        for ($i = 0; $i < self::K; $i++) {
            $t = self::addQ($As1[$i], $s2[$i]);
            $p1 = [];
            $p0 = [];
            for ($x = 0; $x < 256; $x++) {
                [$a1, $a0] = self::power2Round($t[$x]);
                $p1[$x] = $a1;
                $p0[$x] = self::toModQ($a0);
            }
            $pk .= self::packBits($p1, 10);
            $t0[$i] = $p0;
        }

        $tr = Keccak::shake256($pk, 64);
        $sk = $rho . $key . $tr;
        foreach ($s1 as $p) {
            $sk .= self::packCentered($p, self::ETA, 4);
        }
        foreach ($s2 as $p) {
            $sk .= self::packCentered($p, self::ETA, 4);
        }
        foreach ($t0 as $p) {
            $sk .= self::packCentered($p, 1 << (self::D - 1), 13);
        }
        return ['pk' => $pk, 'sk' => $sk];
    }

    /**
     * FIPS 204 Algorithm 7: ML-DSA.Sign_internal(sk, M', rnd).
     */
    public static function signInternal(string $sk, string $mPrime, string $rnd): string
    {
        if (strlen($sk) !== self::SECRET_KEY_BYTES) {
            throw new InvalidArgumentException('ML-DSA-65 secret key must be 4032 bytes');
        }
        if (strlen($rnd) !== 32) {
            throw new InvalidArgumentException('ML-DSA-65 signing randomness must be 32 bytes');
        }
        $rho = substr($sk, 0, 32);
        $key = substr($sk, 32, 32);
        $tr = substr($sk, 64, 64);
        $skb = self::bytes($sk);
        $off = 128;
        $s1Hat = [];
        $s2Hat = [];
        $t0Hat = [];
        for ($i = 0; $i < self::L; $i++, $off += 128) {
            $s1Hat[$i] = self::ntt(self::unpackCentered($skb, $off, self::ETA, 4));
        }
        for ($i = 0; $i < self::K; $i++, $off += 128) {
            $s2Hat[$i] = self::ntt(self::unpackCentered($skb, $off, self::ETA, 4));
        }
        for ($i = 0; $i < self::K; $i++, $off += 416) {
            $t0Hat[$i] = self::ntt(self::unpackCentered($skb, $off, 1 << (self::D - 1), 13));
        }

        $A = self::expandA($rho);
        $mu = Keccak::shake256($tr . $mPrime, 64);
        $rhoPP = Keccak::shake256($key . $rnd . $mu, 64);
        $limit = self::GAMMA2 - self::BETA;

        for ($kappa = 0; $kappa < 0x10000 - self::L; $kappa += self::L) {
            $y = self::expandMask($rhoPP, $kappa);
            $w = self::matVecNtt($A, array_map([self::class, 'ntt'], $y));
            $w1 = [];
            foreach ($w as $i => $p) {
                $o = [];
                for ($x = 0; $x < 256; $x++) {
                    $o[$x] = self::highBits($p[$x]);
                }
                $w1[$i] = $o;
            }
            $cTilde = Keccak::shake256($mu . self::w1Encode($w1), self::CTILDE_BYTES);
            $cHat = self::ntt(self::sampleInBall($cTilde));

            $z = [];
            $ok = true;
            for ($j = 0; $j < self::L; $j++) {
                $z[$j] = self::addQ($y[$j], self::invNtt(self::pointwise($cHat, $s1Hat[$j])));
                if (self::infNorm($z[$j]) >= self::GAMMA1 - self::BETA) {
                    $ok = false;
                    break;
                }
            }
            if (!$ok) {
                continue;
            }

            $wMinusCs2 = [];
            for ($i = 0; $i < self::K && $ok; $i++) {
                $wMinusCs2[$i] = self::subQ($w[$i], self::invNtt(self::pointwise($cHat, $s2Hat[$i])));
                foreach ($wMinusCs2[$i] as $v) {
                    $r0 = self::decompose($v)[1];
                    if ($r0 >= $limit || $r0 <= -$limit) {
                        $ok = false;
                        break;
                    }
                }
            }
            if (!$ok) {
                continue;
            }

            $h = [];
            $ones = 0;
            for ($i = 0; $i < self::K; $i++) {
                $ct0 = self::invNtt(self::pointwise($cHat, $t0Hat[$i]));
                if (self::infNorm($ct0) >= self::GAMMA2) {
                    $ok = false;
                    break;
                }
                // MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2)
                $r = self::addQ($wMinusCs2[$i], $ct0);
                $hi = [];
                for ($x = 0; $x < 256; $x++) {
                    if (self::highBits($r[$x]) !== self::highBits($wMinusCs2[$i][$x])) {
                        $hi[$x] = 1;
                        $ones++;
                    } else {
                        $hi[$x] = 0;
                    }
                }
                $h[$i] = $hi;
            }
            if (!$ok || $ones > self::OMEGA) {
                continue;
            }

            $sig = $cTilde;
            foreach ($z as $p) {
                $sig .= self::packCentered($p, self::GAMMA1, 20);
            }
            return $sig . self::hintBitPack($h);
        }

        throw new RuntimeException('ML-DSA-65 signing exceeded the counter range');
    }

    /**
     * FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, M', sigma).
     */
    public static function verifyInternal(string $pk, string $mPrime, string $sig): bool
    {
        if (strlen($pk) !== self::PUBLIC_KEY_BYTES || strlen($sig) !== self::SIGNATURE_BYTES) {
            return false;
        }
        $rho = substr($pk, 0, 32);
        $pkb = self::bytes($pk);
        $sigb = self::bytes($sig);

        $cTilde = substr($sig, 0, self::CTILDE_BYTES);
        $z = [];
        for ($j = 0; $j < self::L; $j++) {
            $z[$j] = self::unpackCentered($sigb, self::CTILDE_BYTES + $j * 640, self::GAMMA1, 20);
            if (self::infNorm($z[$j]) >= self::GAMMA1 - self::BETA) {
                return false;
            }
        }
        $h = self::hintBitUnpack(array_slice($sigb, self::CTILDE_BYTES + self::L * 640));
        if ($h === null) {
            return false;
        }

        $A = self::expandA($rho);
        $tr = Keccak::shake256($pk, 64);
        $mu = Keccak::shake256($tr . $mPrime, 64);
        $cHat = self::ntt(self::sampleInBall($cTilde));
        $Az = self::matVecNtt($A, array_map([self::class, 'ntt'], $z));

        $w1 = [];
        for ($i = 0; $i < self::K; $i++) {
            $t1 = self::unpackBits($pkb, 32 + $i * 320, 10);
            for ($x = 0; $x < 256; $x++) {
                $t1[$x] <<= self::D;
            }
            $wApprox = self::subQ($Az[$i], self::invNtt(self::pointwise($cHat, self::ntt($t1))));
            $o = [];
            for ($x = 0; $x < 256; $x++) {
                $o[$x] = self::useHint($h[$i][$x], $wApprox[$x]);
            }
            $w1[$i] = $o;
        }
        $cTilde2 = Keccak::shake256($mu . self::w1Encode($w1), self::CTILDE_BYTES);
        return hash_equals($cTilde2, $cTilde);
    }

    // ------------------------------------------------------------ External API (Alg. 1-3)

    private static function formatMessage(string $message, string $context): string
    {
        if (strlen($context) > 255) {
            throw new InvalidArgumentException('ML-DSA-65 context must be at most 255 bytes');
        }
        return "\x00" . chr(strlen($context)) . $context . $message;
    }

    /**
     * FIPS 204 Algorithm 1: ML-DSA.KeyGen from a 32-byte seed xi.
     * The signing key is the seed itself (the compact form); the expanded secret key is derived on demand.
     *
     * @return array{verifyKey: string, signingKey: string}
     */
    public static function keyGen(string $seed32): array
    {
        $kp = self::keyGenInternal($seed32);
        return ['verifyKey' => $kp['pk'], 'signingKey' => $seed32];
    }

    /**
     * FIPS 204 Algorithm 2: ML-DSA.Sign with the seed-form signing key.
     * Hedged by default; pass $deterministic = true for rnd = 0^32.
     */
    public static function sign(string $signingSeed32, string $message, string $context = '', bool $deterministic = false): string
    {
        $sk = self::keyGenInternal($signingSeed32)['sk'];
        $rnd = $deterministic ? str_repeat("\x00", 32) : random_bytes(32);
        return self::signInternal($sk, self::formatMessage($message, $context), $rnd);
    }

    /**
     * FIPS 204 Algorithm 3: ML-DSA.Verify.
     */
    public static function verify(string $verifyKey, string $message, string $sig, string $context = ''): bool
    {
        if (strlen($context) > 255) {
            return false;
        }
        return self::verifyInternal($verifyKey, self::formatMessage($message, $context), $sig);
    }
}
