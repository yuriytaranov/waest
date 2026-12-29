<?php
declare(strict_types=1);

namespace Waest;

use InvalidArgumentException;
use LogicException;
use RuntimeException;
use Throwable;

final class DecryptingStream extends EncryptedStreamDecorator
{
    use PaddingTrait;

    private const BLOCK_SIZE = 16;
    private const MAC_LENGTH = 10;
    private const CHUNK_SIZE = 65536;

    /** @var resource|null Verified IV followed by ciphertext. Never cache plaintext on disk. */
    private $cache = null;
    private ?int $size = null;
    private int $position = 0;

    protected function processRead(string $data): string
    {
        throw new LogicException('Use DecryptingStream::read() to read authenticated data.');
    }

    protected function processWrite(string $data): string
    {
        throw new LogicException('DecryptingStream is read-only.');
    }

    public function isWritable(): bool
    {
        return false;
    }

    public function write(string $string): int
    {
        throw new RuntimeException('DecryptingStream is read-only.');
    }

    public function read(int $length): string
    {
        if ($length <= 0) {
            return '';
        }

        $length = min($length, $this->verifiedSize() - $this->position);
        if ($length === 0) {
            return '';
        }

        $skip = $this->position % self::BLOCK_SIZE;
        $blocks = intdiv($length + $skip + self::BLOCK_SIZE - 1, self::BLOCK_SIZE);
        $plain = $this->decryptBlocks($this->cache, $this->position - $skip, $blocks * self::BLOCK_SIZE);
        $this->position += $length;

        return substr($plain, $skip, $length);
    }

    public function getContents(): string
    {
        $result = '';
        while (!$this->eof()) {
            $result .= $this->read(self::CHUNK_SIZE);
        }

        return $result;
    }

    public function __toString(): string
    {
        try {
            $this->rewind();
            return $this->getContents();
        } catch (Throwable) {
            return '';
        }
    }

    public function eof(): bool
    {
        return $this->position >= $this->verifiedSize();
    }

    public function tell(): int
    {
        return $this->position;
    }

    public function isSeekable(): bool
    {
        return $this->cache !== null || $this->stream->isReadable();
    }

    public function seek(int $offset, int $whence = SEEK_SET): void
    {
        $len = $this->verifiedSize();
        $newPos = match ($whence) {
            SEEK_SET => $offset,
            SEEK_CUR => $this->position + $offset,
            SEEK_END => $len + $offset,
            default => throw new InvalidArgumentException('Invalid seek whence.'),
        };
        if ($newPos < 0) {
            throw new RuntimeException('Seek before start of stream.');
        }

        $this->position = min($newPos, $len);
    }

    public function rewind(): void
    {
        $this->position = 0;
    }

    public function getSize(): ?int
    {
        return $this->size;
    }

    public function close(): void
    {
        $this->releaseCache();
        parent::close();
    }

    public function detach()
    {
        $this->releaseCache();
        return parent::detach();
    }

    private function releaseCache(): void
    {
        if ($this->cache !== null) {
            fclose($this->cache);
            $this->cache = null;
        }
        $this->size = null;
        $this->position = 0;
    }

    /**
     * The MAC covers the entire file. Verify it before returning even one byte.
     * php://temp spills ciphertext to disk when the in-memory limit is reached.
     */
    private function verifiedSize(): int
    {
        if ($this->size !== null) {
            return $this->size;
        }

        $cache = fopen('php://temp', 'w+b');
        if ($cache === false) {
            throw new RuntimeException('Cannot open ciphertext cache.');
        }

        try {
            $length = $this->authenticate($cache);
            $lastOffset = $length - self::BLOCK_SIZE;
            $last = $this->decryptBlocks($cache, $lastOffset, self::BLOCK_SIZE);
            $this->size = $lastOffset + strlen(self::removePadding($last));
            $this->cache = $cache;

            return $this->size;
        } catch (Throwable $e) {
            fclose($cache);
            throw $e;
        }
    }

    /** @param resource $cache */
    private function authenticate($cache): int
    {
        if ($this->stream->isSeekable()) {
            $this->stream->rewind();
        }

        $hmac = hash_init('sha256', HASH_HMAC, $this->macKey);
        hash_update($hmac, $this->iv);
        if (fwrite($cache, $this->iv) !== self::BLOCK_SIZE) {
            throw new RuntimeException('Cannot cache IV.');
        }

        // Retain the last ten bytes even if the tag spans several short reads.
        $tail = '';
        $length = 0;
        while (!$this->stream->eof()) {
            $chunk = $this->stream->read(self::CHUNK_SIZE);
            if ($chunk === '' && !$this->stream->eof()) {
                throw new RuntimeException('Ciphertext stream made no progress.');
            }
            $tail .= $chunk;
            if (strlen($tail) <= self::MAC_LENGTH) {
                continue;
            }

            $cipher = substr($tail, 0, -self::MAC_LENGTH);
            $tail = substr($tail, -self::MAC_LENGTH);
            hash_update($hmac, $cipher);
            if (fwrite($cache, $cipher) !== strlen($cipher)) {
                throw new RuntimeException('Cannot cache ciphertext.');
            }
            $length += strlen($cipher);
        }

        if ($length === 0 || $length % self::BLOCK_SIZE !== 0) {
            throw new RuntimeException('Invalid encrypted payload length.');
        }
        $expected = substr(hash_final($hmac, true), 0, self::MAC_LENGTH);
        if (!hash_equals($expected, $tail)) {
            throw new RuntimeException('MAC verification failed.');
        }

        return $length;
    }

    /** @param resource $cache */
    private function decryptBlocks($cache, int $offset, int $length): string
    {
        // With the IV prepended, the plaintext offset points at the previous
        // ciphertext block, which is the IV for this range.
        if (fseek($cache, $offset) !== 0) {
            throw new RuntimeException('Cannot seek in ciphertext cache.');
        }
        $iv = fread($cache, self::BLOCK_SIZE);
        $cipher = stream_get_contents($cache, $length);
        if ($iv === false || strlen($iv) !== self::BLOCK_SIZE || $cipher === false || strlen($cipher) !== $length) {
            throw new RuntimeException('Cannot read cached ciphertext.');
        }
        $plain = openssl_decrypt(
            $cipher,
            'aes-256-cbc',
            $this->cipherKey,
            OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $iv,
        );
        if ($plain === false) {
            throw new RuntimeException('Decryption failed.');
        }

        return $plain;
    }
}
