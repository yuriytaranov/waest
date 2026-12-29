<?php
declare(strict_types=1);

namespace Waest\Tests;

use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use PHPUnit\Framework\TestCase;
use Random\RandomException;
use Waest\EncryptingStream;

final class EncryptingStreamTest extends TestCase
{
    /**
     * @throws RandomException
     */
    public function testEncryptingStreamWritesCiphertextAndMacAtEndWithChunkedWrites(): void
    {
        $mediaKey = random_bytes(32);
        $mediaType = 'IMAGE';

        $plain = random_bytes(4096 + 7);
        $chunks = [
            substr($plain, 0, 1),
            substr($plain, 1, 17),
            substr($plain, 18, 31),
            substr($plain, 49, 1024),
            substr($plain, 1073),
        ];

        $out = Utils::streamFor('');
        $enc = new EncryptingStream($out, $mediaKey, $mediaType);

        $total = 0;
        foreach ($chunks as $c) {
            $total += $enc->write($c);
        }
        self::assertSame(strlen($plain), $total);

        $enc->close();

        $out->rewind();
        $all = $out->getContents();

        $expanded = hash_hkdf('sha256', $mediaKey, 112, 'WhatsApp Image Keys');
        $iv = substr($expanded, 0, 16);
        $cipherKey = substr($expanded, 16, 32);
        $macKey = substr($expanded, 48, 32);

        $ciphertextExpected = openssl_encrypt(
            $plain,
            'aes-256-cbc',
            $cipherKey,
            OPENSSL_RAW_DATA,
            $iv,
        );
        self::assertNotFalse($ciphertextExpected);

        $macFull = hash_hmac('sha256', $iv . $ciphertextExpected, $macKey, true);
        $mac10 = substr($macFull, 0, 10);

        self::assertSame($ciphertextExpected . $mac10, $all);
    }

    public function testSidecarUsesTheEncryptedStreamWithoutRereadingTheSource(): void
    {
        $mediaKey = random_bytes(32);
        $plain = random_bytes(65536 + 139);
        $source = Utils::streamFor($plain);
        $bytesRead = 0;
        $input = FnStream::decorate($source, [
            'read' => static function (int $length) use ($source, &$bytesRead): string {
                $part = $source->read(min(317, $length));
                $bytesRead += strlen($part);
                return $part;
            },
            'isSeekable' => static fn (): bool => false,
        ]);

        $enc = new EncryptingStream($input, $mediaKey, 'AUDIO');
        $encrypted = $enc->read(7) . $enc->getContents();
        self::assertSame(strlen($plain), $bytesRead);
        self::assertSame(strlen($encrypted), $enc->tell());
        self::assertTrue($enc->eof());

        $expanded = hash_hkdf('sha256', $mediaKey, 112, 'WhatsApp Audio Keys');
        $macKey = substr($expanded, 48, 32);
        $signed = substr($expanded, 0, 16) . $encrypted;
        $first = hash_hmac('sha256', substr($signed, 0, 65552), $macKey, true);
        $last = hash_hmac('sha256', substr($signed, 65536), $macKey, true);
        self::assertSame(substr($first, 0, 10) . substr($last, 0, 10), $enc->getSidecar());
    }

    public function testShortWritesAndFinalization(): void
    {
        $key = random_bytes(32);
        $sink = Utils::streamFor('');
        $short = FnStream::decorate($sink, [
            'write' => static fn (string $data): int => $sink->write(substr($data, 0, 3)),
        ]);
        $writer = new EncryptingStream($short, $key, 'DOCUMENT');
        $writer->write(str_repeat('a', 16));
        $writer->close();
        $writer->close();

        self::assertSame(42, $sink->getSize());
        self::assertSame('', $writer->getSidecar());
        self::assertFalse($writer->isWritable());
        $this->expectException(\RuntimeException::class);
        $writer->write('x');
    }
}
