<?php
declare(strict_types=1);

namespace Waest;

use HashContext;
use Psr\Http\Message\StreamInterface;
use RuntimeException;
use Throwable;

/**
 * Either read encrypted bytes from a plaintext source or write plaintext to a
 * ciphertext sink. A single instance cannot switch direction mid-message.
 */
final class EncryptingStream extends EncryptedStreamDecorator
{
    use PaddingTrait;

    private const BLOCK_SIZE = 16;
    private const CHUNK_SIZE = 65536;
    private const MAC_LENGTH = 10;

    private string $plainBuffer = '';
    private string $currentIv;
    private HashContext $hmac;
    private ?string $sidecarBuffer = null;
    private string $sidecar = '';
    private bool $finalized = false;
    private ?string $mode = null;
    private string $pending = '';
    private int $position = 0;

    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        parent::__construct($stream, $mediaKey, $mediaType);
        $this->resetState();
    }

    private function resetState(): void
    {
        $this->currentIv = $this->iv;
        $this->hmac = hash_init('sha256', HASH_HMAC, $this->macKey);
        hash_update($this->hmac, $this->iv);
        if (in_array(strtoupper(trim($this->mediaType)), ['AUDIO', 'VIDEO'], true)) {
            $this->sidecarBuffer = $this->iv;
        }
        $this->sidecar = $this->plainBuffer = $this->pending = '';
        $this->finalized = false;
        $this->position = 0;
    }

    /** Complete after close() in write mode or after reading to EOF. */
    public function getSidecar(): string
    {
        return $this->sidecar;
    }

    protected function processWrite(string $data): string
    {
        $data = $this->plainBuffer . $data;
        $full = strlen($data) - strlen($data) % self::BLOCK_SIZE;
        $this->plainBuffer = substr($data, $full);

        return $full === 0 ? '' : $this->encryptBlocks(substr($data, 0, $full));
    }

    protected function processRead(string $data): string
    {
        return $this->processWrite($data);
    }

    private function encryptBlocks(string $plain): string
    {
        $cipher = openssl_encrypt(
            $plain,
            'aes-256-cbc',
            $this->cipherKey,
            OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $this->currentIv,
        );
        if ($cipher === false) {
            throw new RuntimeException('Encryption failed.');
        }

        $this->currentIv = substr($cipher, -self::BLOCK_SIZE);
        hash_update($this->hmac, $cipher);
        $this->updateSidecar($cipher);

        return $cipher;
    }

    private function finish(): string
    {
        $last = $this->encryptBlocks(self::addPadding($this->plainBuffer));
        $this->plainBuffer = '';
        $mac = substr(hash_final($this->hmac, true), 0, self::MAC_LENGTH);
        $this->updateSidecar($mac);
        if ($this->sidecarBuffer !== null) {
            $this->signWindow($this->sidecarBuffer);
            $this->sidecarBuffer = null;
        }
        $this->finalized = true;

        return $last . $mac;
    }

    /** Windows over IV || ciphertext || MAC, with a one-block overlap. */
    private function updateSidecar(string $bytes): void
    {
        if ($this->sidecarBuffer === null) {
            return;
        }

        $window = self::CHUNK_SIZE + self::BLOCK_SIZE;
        $data = $this->sidecarBuffer . $bytes;
        $offset = 0;
        while ($offset + $window <= strlen($data)) {
            $this->signWindow(substr($data, $offset, $window));
            $offset += self::CHUNK_SIZE;
        }
        $this->sidecarBuffer = substr($data, $offset);
    }

    private function signWindow(string $window): void
    {
        $mac = hash_hmac('sha256', $window, $this->macKey, true);
        $this->sidecar .= substr($mac, 0, self::MAC_LENGTH);
    }

    public function isWritable(): bool
    {
        return !$this->finalized && $this->mode !== 'read' && $this->stream->isWritable();
    }

    public function write(string $string): int
    {
        if (!$this->isWritable()) {
            throw new RuntimeException('Encryption stream is not writable.');
        }
        $this->mode = 'write';
        $length = strlen($string);
        for ($offset = 0; $offset < $length; $offset += self::CHUNK_SIZE) {
            $this->writeAll($this->processWrite(substr($string, $offset, self::CHUNK_SIZE)));
        }
        $this->position += $length;

        return $length;
    }

    private function writeAll(string $data): void
    {
        $offset = 0;
        while ($offset < strlen($data)) {
            $written = $this->stream->write(substr($data, $offset));
            if ($written <= 0) {
                throw new RuntimeException('Failed to write encrypted data.');
            }
            $offset += $written;
        }
    }

    public function close(): void
    {
        // An untouched, nonempty source must never be overwritten on close.
        $unusedSource = $this->mode === null && $this->stream->isReadable()
            && (!$this->stream->isWritable() || $this->stream->getSize() !== 0);
        if ($this->mode === 'read' || $unusedSource) {
            $this->mode = 'read';
            $this->stream->close();
            $this->pending = '';
            $this->finalized = true;
        } elseif ($this->isWritable()) {
            // The caller owns the sink and can read the finished payload.
            $this->mode = 'write';
            $this->writeAll($this->finish());
        }
    }

    public function isReadable(): bool
    {
        return $this->mode !== 'write' && $this->stream->isReadable();
    }

    public function read(int $length): string
    {
        if ($length <= 0) {
            return '';
        }
        if (!$this->isReadable()) {
            throw new RuntimeException('Encryption stream is not readable.');
        }
        $this->mode = 'read';
        while (strlen($this->pending) < $length && !$this->finalized) {
            if ($this->stream->eof()) {
                $this->pending .= $this->finish();
                break;
            }
            $needed = max(self::BLOCK_SIZE, $length - strlen($this->pending));
            $chunk = $this->stream->read(min(self::CHUNK_SIZE, $needed));
            if ($chunk === '' && !$this->stream->eof()) {
                throw new RuntimeException('Plaintext stream made no progress.');
            }
            $this->pending .= $this->processRead($chunk);
        }

        $result = substr($this->pending, 0, $length);
        $this->pending = substr($this->pending, strlen($result));
        $this->position += strlen($result);

        return $result;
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
            if ($this->isSeekable()) {
                $this->rewind();
            }
            return $this->getContents();
        } catch (Throwable) {
            return '';
        }
    }

    public function tell(): int
    {
        return $this->position;
    }

    public function eof(): bool
    {
        return $this->finalized && $this->pending === '';
    }

    public function getSize(): ?int
    {
        $size = $this->stream->getSize();
        if ($this->mode === 'write' || $size === null) {
            return $size;
        }

        return (intdiv($size, self::BLOCK_SIZE) + 1) * self::BLOCK_SIZE + self::MAC_LENGTH;
    }

    public function isSeekable(): bool
    {
        return $this->isReadable() && $this->stream->isSeekable();
    }

    public function rewind(): void
    {
        if (!$this->isSeekable()) {
            throw new RuntimeException('Cannot rewind this encryption stream.');
        }
        $this->stream->rewind();
        $this->mode = 'read';
        $this->resetState();
    }

    public function seek(int $offset, int $whence = SEEK_SET): void
    {
        if (!$this->isSeekable()) {
            throw new RuntimeException('Cannot seek this encryption stream.');
        }
        $target = match ($whence) {
            SEEK_SET => $offset,
            SEEK_CUR => $this->position + $offset,
            SEEK_END => ($this->getSize() ?? throw new RuntimeException('Unknown stream size.')) + $offset,
            default => throw new RuntimeException('Invalid seek whence.'),
        };
        if ($target < 0) {
            throw new RuntimeException('Cannot seek before the start of the stream.');
        }
        if ($target < $this->position) {
            $this->rewind();
        }
        while ($target > $this->position && !$this->eof()) {
            $this->read(min(self::CHUNK_SIZE, $target - $this->position));
        }
    }
}
