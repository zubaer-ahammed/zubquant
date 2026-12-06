<?php

declare(strict_types=1);

namespace Zubaer\LaravelZubQuant\Casts;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Database\Eloquent\Model;
use RuntimeException;
use Zubaer\ZubQuant\ZubQuant;

/**
 * Eloquent Cast that seals attributes using the X-Wing Post-Quantum Public Key on write.
 *
 * Zero-Knowledge Mode:
 * - If ZUBQUANT_PRIVATE_KEY is present in config, reading the attribute automatically decrypts it.
 * - If ZUBQUANT_PRIVATE_KEY is omitted on the web server (Zero-Knowledge mode), reading the attribute
 *   returns the raw `zpq1.xwing-aes256gcm...` envelope so it can be sent to the Admin's browser and
 *   decrypted client-side via the `zubquant` NPM package!
 */
class AsQuantumSealed implements CastsAttributes
{
    public function __construct(
        private readonly bool $asJson = false
    ) {
    }

    private static function isValidSealedEnvelope(string $value): bool
    {
        return 1 === preg_match(
            '/^zpq1\.xwing-aes256gcm\.[A-Za-z0-9_-]{1000,}\.[A-Za-z0-9_-]{12,32}\.[A-Za-z0-9_-]{16,}$/',
            $value
        );
    }

    public function get(Model $model, string $key, mixed $value, array $attributes): mixed
    {
        if ($value === null || $value === '') {
            return null;
        }

        $privateKey = function_exists('config') ? config('zubquant.private_key') : null;
        if (!is_string($privateKey) || $privateKey === '' || !self::isValidSealedEnvelope((string) $value)) {
            return $value;
        }

        return ZubQuant::open((string) $value, $privateKey, [
            'parseJson' => $this->asJson,
            'aad' => $model->getTable() . '.' . $key,
        ]);
    }

    public function set(Model $model, string $key, mixed $value, array $attributes): mixed
    {
        if ($value === null) {
            return null;
        }

        if (is_string($value) && self::isValidSealedEnvelope($value)) {
            return $value;
        }

        $publicKey = function_exists('config') ? config('zubquant.public_key') : null;
        if (!is_string($publicKey) || $publicKey === '') {
            throw new RuntimeException('No ZUBQUANT_PUBLIC_KEY configured.');
        }

        return ZubQuant::seal($value, $publicKey, [
            'aad' => $model->getTable() . '.' . $key,
        ]);
    }
}

