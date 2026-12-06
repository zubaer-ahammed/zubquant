<?php

declare(strict_types=1);

namespace Zubaer\LaravelZubQuant\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Throwable;
use Zubaer\ZubQuant\ZubQuant;

/**
 * Verifies incoming requests/webhooks signed with ML-DSA-65 (NIST FIPS 204).
 */
class VerifyQuantumSignature
{
    public function handle(Request $request, Closure $next, ?string $verifyKeyConfig = null): Response
    {
        $token = $request->header('X-ZubQuant-Signature');
        $verifyKey = null;

        if (is_string($verifyKeyConfig) && $verifyKeyConfig !== '') {
            $verifyKey = str_starts_with($verifyKeyConfig, 'zpq1_mldsa_vfy_')
                ? $verifyKeyConfig
                : (function_exists('config') ? config($verifyKeyConfig) : null);
        } elseif (function_exists('config')) {
            $verifyKey = config('zubquant.verify_key');
        }

        if (!is_string($token) || $token === '' || !is_string($verifyKey) || $verifyKey === '') {
            abort(401, 'Missing Post-Quantum Signature (X-ZubQuant-Signature).');
        }

        try {
            $result = ZubQuant::verify($token, $verifyKey);
        } catch (Throwable) {
            abort(403, 'Invalid ML-DSA-65 Post-Quantum Signature.');
        }

        if (
            empty($result['valid'])
            || !is_string($result['payload'])
            || !hash_equals($result['payload'], $request->getContent())
        ) {
            abort(403, 'Invalid ML-DSA-65 Post-Quantum Signature.');
        }

        return $next($request);
    }
}

