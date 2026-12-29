<?php
declare(strict_types=1);

namespace Waest\Tests;

use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\NoSeekStream;
use GuzzleHttp\Psr7\Utils;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use RuntimeException;
use Waest\DecryptingStream;
use Waest\EncryptingStream;

final class DecryptingStreamTest extends TestCase
{
    /**
     * @throws RandomException
     */
    public function testRoundTripAllMediaTypes(): void
    {
        foreach (['IMAGE', 'VIDEO', 'AUDIO', 'DOCUMENT'] as $mediaType) {
            $mediaKey = random_bytes(32);
            $plain = random_bytes(12345);

            $out = Utils::streamFor('');
            $enc = new EncryptingStream($out, $mediaKey, $mediaType);
            $enc->write($plain);
            $enc->close();

            $out->rewind();
            $dec = new DecryptingStream($out, $mediaKey, $mediaType);
            self::assertSame($plain, $dec->getContents(), "round-trip for {$mediaType}");
        }
    }

    /**
     * @throws RandomException
     */
    public function testRoundTripEmptyPlaintext(): void
    {
        $mediaKey = random_bytes(32);
        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, 'IMAGE');
        $enc->close();

        $out->rewind();
        $dec = new DecryptingStream($out, $mediaKey, 'IMAGE');
        self::assertSame('', $dec->getContents());
    }

    /**
     * @throws RandomException
     */
    public function testMacFailureThrows(): void
    {
        $mediaKey = random_bytes(32);
        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, 'IMAGE');
        $enc->write('secret data');
        $enc->close();

        $out->rewind();
        $blob = $out->getContents();
        self::assertGreaterThan(10, strlen($blob));
        $corrupt = $blob;
        $corrupt[-1] = chr(ord($corrupt[-1]) ^ 1);
        $badStream = Utils::streamFor($corrupt);

        $dec = new DecryptingStream($badStream, $mediaKey, 'IMAGE');
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('MAC verification failed.');
        $dec->read(1);
    }

    /**
     * @throws RandomException
     */
    public function testWrongKeyThrowsMacOrDecryptFailure(): void
    {
        $mediaKey = random_bytes(32);
        $wrongKey = random_bytes(32);
        self::assertNotSame($mediaKey, $wrongKey);

        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, 'IMAGE');
        $enc->write('x');
        $enc->close();

        $out->rewind();
        $dec = new DecryptingStream($out, $wrongKey, 'IMAGE');
        $this->expectException(RuntimeException::class);
        $dec->getContents();
    }

    /**
     * @throws RandomException
     */
    public function testDecryptMatchesReferenceFromReadmeAlgorithm(): void
    {
        $mediaKey = random_bytes(32);
        $mediaType = 'VIDEO';
        $plain = random_bytes(8000);

        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, $mediaType);
        $enc->write($plain);
        $enc->close();
        $out->rewind();
        $cipherMac = $out->getContents();

        $expanded = hash_hkdf('sha256', $mediaKey, 112, 'WhatsApp Video Keys');
        $iv = substr($expanded, 0, 16);
        $cipherKey = substr($expanded, 16, 32);
        $macKey = substr($expanded, 48, 32);

        $cipher = substr($cipherMac, 0, -10);
        $mac = substr($cipherMac, -10);
        self::assertSame(
            $mac,
            substr(hash_hmac('sha256', $iv . $cipher, $macKey, true), 0, 10),
        );

        $refPlain = openssl_decrypt(
            $cipher,
            'aes-256-cbc',
            $cipherKey,
            OPENSSL_RAW_DATA,
            $iv,
        );
        self::assertSame($plain, $refPlain);

        $out->rewind();
        $dec = new DecryptingStream($out, $mediaKey, $mediaType);
        self::assertSame($refPlain, $dec->getContents());
    }

    /**
     * @throws RandomException
     */
    public function testReadAndSeekOnPlaintextView(): void
    {
        $mediaKey = random_bytes(32);
        $plain = 'hello world';
        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, 'DOCUMENT');
        $enc->write($plain);
        $enc->close();

        $out->rewind();
        $dec = new DecryptingStream($out, $mediaKey, 'DOCUMENT');
        self::assertSame('hel', $dec->read(3));
        self::assertSame(3, $dec->tell());
        self::assertSame('lo ', $dec->read(3));
        $dec->seek(6);
        self::assertSame('world', $dec->read(10));
        self::assertTrue($dec->eof());
    }

    public function testShortReadsAcrossMacAndBlockBoundaries(): void
    {
        $key = random_bytes(32);
        $plain = str_repeat('0123456789abcdef', 4);
        $source = Utils::streamFor('');
        $writer = new EncryptingStream($source, $key, 'DOCUMENT');
        $writer->write($plain);
        $writer->close();
        $source->rewind();

        $input = FnStream::decorate($source, [
            'isSeekable' => static fn (): bool => false,
            'read' => static fn (int $length): string => $source->read(min(3, $length)),
        ]);
        $reader = new DecryptingStream($input, $key, 'DOCUMENT');
        self::assertSame(substr($plain, 0, 15), $reader->read(15));
        self::assertSame(substr($plain, 15, 2), $reader->read(2));
        $reader->seek(-1, SEEK_CUR);
        self::assertSame(substr($plain, 16), $reader->getContents());
        $reader->rewind();
        self::assertSame($plain, (string) $reader);
    }

    public function testSeekAcrossTemporaryFileBoundaryOnNonSeekableSource(): void
    {
        $key = random_bytes(32);
        $source = Utils::streamFor(Utils::tryFopen('php://temp', 'w+b'));
        $writer = new EncryptingStream($source, $key, 'DOCUMENT');
        $chunk = str_repeat('0123456789abcdef', 4096);
        for ($i = 0; $i < 32; ++$i) {
            $writer->write($chunk);
        }
        $writer->write('end');
        $writer->close();
        $source->rewind();

        $reader = new DecryptingStream(new NoSeekStream($source), $key, 'DOCUMENT');
        $reader->seek(2 * 1024 * 1024 - 3);
        self::assertSame('defend', $reader->read(10));
        self::assertTrue($reader->eof());
        $reader->rewind();
        self::assertSame('0123', $reader->read(4));
        $reader->close();
        self::assertFalse($reader->isReadable());
    }

    public function testTruncatedPayloadNeverReturnsPlaintext(): void
    {
        $reader = new DecryptingStream(Utils::streamFor(str_repeat('x', 25)), random_bytes(32), 'IMAGE');
        $this->expectException(RuntimeException::class);
        $reader->read(1);
    }

    public function testWriteThrows(): void
    {
        $dec = new DecryptingStream(Utils::streamFor(''), random_bytes(32), 'IMAGE');
        $this->expectException(RuntimeException::class);
        $dec->write('x');
    }
}
