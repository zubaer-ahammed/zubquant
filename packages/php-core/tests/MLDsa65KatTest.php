<?php

declare(strict_types=1);

// ML-DSA-65 (FIPS 204) against reference values produced by OpenSSL (spec/mldsa65-kat.json).
// Run: php packages/php-core/tests/MLDsa65KatTest.php [path/to/Crypto/dir]

$srcDir = $argv[1] ?? __DIR__ . '/../src';
require_once $srcDir . '/Keccak.php';
require_once $srcDir . '/MLDsa65.php';

use Zubaer\ZubQuant\MLDsa65;

$katPath = __DIR__ . '/../../../spec/mldsa65-kat.json';
$kat = json_decode((string) file_get_contents($katPath), true);
if (!is_array($kat) || empty($kat['vectors'])) {
    fwrite(STDERR, "Missing or empty spec/mldsa65-kat.json\n");
    exit(1);
}

$failures = 0;
$checks = 0;
function check(bool $ok, string $message): void
{
    global $failures, $checks;
    $checks++;
    if (!$ok) {
        $failures++;
        fwrite(STDERR, "FAIL: {$message}\n");
    }
}

$start = microtime(true);
foreach ($kat['vectors'] as $n => $v) {
    $xi = hex2bin($v['xi']);
    $msg = hex2bin($v['msg']);
    $ctx = hex2bin($v['ctx']);

    $kp = MLDsa65::keyGenInternal($xi);
    check(hash('sha3-256', $kp['pk']) === $v['pkSha3'], "vector {$n}: public key matches OpenSSL");
    check(hash('sha3-256', $kp['sk']) === $v['skSha3'], "vector {$n}: expanded secret key matches OpenSSL");
    if (isset($v['pk'])) {
        check(bin2hex($kp['pk']) === $v['pk'], "vector {$n}: public key bytes match OpenSSL");
    }
    check(MLDsa65::keyGen($xi)['verifyKey'] === $kp['pk'], "vector {$n}: keyGen() verifyKey equals pk");

    $det = MLDsa65::sign($xi, $msg, $ctx, true);
    check(hash('sha3-256', $det) === $v['sigDeterministicSha3'], "vector {$n}: deterministic signature matches OpenSSL");

    $hedged = hex2bin($v['sigHedged']);
    check(MLDsa65::verify($kp['pk'], $msg, $hedged, $ctx), "vector {$n}: verifies OpenSSL hedged signature");
    check(!MLDsa65::verify($kp['pk'], $msg . "\x00", $hedged, $ctx), "vector {$n}: rejects changed message");
    check(!MLDsa65::verify($kp['pk'], $msg, $hedged, $ctx . 'x'), "vector {$n}: rejects wrong context");

    foreach ($v['variants'] as $var) {
        if (isset($var['truncate'])) {
            $bad = substr($hedged, 0, $var['truncate']);
        } else {
            $bad = $hedged;
            $bad[$var['offset']] = chr($var['value']);
        }
        check(MLDsa65::verify($kp['pk'], $msg, $bad, $ctx) === $var['valid'], "vector {$n}: {$var['name']} verdict matches OpenSSL");
    }

    if ($n < 3) {
        $own = MLDsa65::sign($xi, $msg, $ctx);
        check(strlen($own) === MLDsa65::SIGNATURE_BYTES, "vector {$n}: hedged signature length");
        check(MLDsa65::verify($kp['pk'], $msg, $own, $ctx), "vector {$n}: hedged signature round-trips");
    }
}

printf("%d/%d ML-DSA-65 checks passed against OpenSSL reference values (%.2fs)\n", $checks - $failures, $checks, microtime(true) - $start);
exit($failures === 0 ? 0 : 1);
