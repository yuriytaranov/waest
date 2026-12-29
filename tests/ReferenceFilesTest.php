<?php
declare(strict_types=1);

namespace Waest\Tests;

use GuzzleHttp\Psr7\NoSeekStream;
use GuzzleHttp\Psr7\Utils;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Waest\DecryptingStream;
use Waest\EncryptingStream;

final class ReferenceFilesTest extends TestCase
{
    public static function mediaTypes(): iterable
    {
        foreach (['IMAGE', 'AUDIO', 'VIDEO'] as $type) {
            yield $type => [$type];
        }
    }

    #[DataProvider('mediaTypes')]
    public function testEncryptionMatchesPublishedBytes(string $type): void
    {
        $out = Utils::streamFor('');
        $writer = new EncryptingStream($out, self::fixture($type, 'key'), $type);
        foreach (str_split(self::fixture($type, 'original'), 8191) as $chunk) {
            self::assertSame(strlen($chunk), $writer->write($chunk));
        }
        $writer->close();

        self::assertSame(self::fixture($type, 'encrypted'), (string) $out);
    }

    #[DataProvider('mediaTypes')]
    public function testDecryptionOfPublishedBytes(string $type): void
    {
        $source = new NoSeekStream(Utils::streamFor(self::fixture($type, 'encrypted')));
        $reader = new DecryptingStream($source, self::fixture($type, 'key'), $type);
        $plain = '';
        while (!$reader->eof()) {
            $plain .= $reader->read(4093);
        }

        self::assertSame(self::fixture($type, 'original'), $plain);
        self::assertSame(strlen($plain), $reader->getSize());
        $reader->seek(-17, SEEK_END);
        self::assertSame(substr($plain, -17), $reader->getContents());
    }

    #[DataProvider('mediaTypes')]
    public function testEncryptionOnReadMatchesPublishedBytes(string $type): void
    {
        $source = Utils::streamFor(self::fixture($type, 'original'));
        $reader = new EncryptingStream($source, self::fixture($type, 'key'), $type);
        $expected = self::fixture($type, 'encrypted');
        self::assertSame(strlen($expected), $reader->getSize());
        self::assertSame($expected, $reader->read(5) . $reader->getContents());
        if ($type === 'VIDEO') {
            self::assertSame(self::fixture('VIDEO', 'sidecar'), $reader->getSidecar());
        }
        $reader->seek(13);
        self::assertSame(substr($expected, 13, 57), $reader->read(57));
        $reader->seek(-10, SEEK_END);
        self::assertSame(substr($expected, -10), $reader->getContents());
    }

    public function testVideoSidecarMatchesAllSevenPublishedTags(): void
    {
        $writer = new EncryptingStream(Utils::streamFor(''), self::fixture('VIDEO', 'key'), 'VIDEO');
        foreach (str_split(self::fixture('VIDEO', 'original'), 65536) as $chunk) {
            $writer->write($chunk);
        }
        $writer->close();

        self::assertSame(self::fixture('VIDEO', 'sidecar'), $writer->getSidecar());
    }

    private static function fixture(string $type, string $extension): string
    {
        $path = __DIR__ . "/fixtures/{$type}.{$extension}";
        $data = file_get_contents($path);
        self::assertNotFalse($data, $path);

        return $data;
    }
}
