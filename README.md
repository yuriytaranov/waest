# WAEST — WhatsApp Encryption Stream

[![PHPUnit](https://github.com/yuriytaranov/waest/actions/workflows/phpunit.yml/badge.svg?branch=main)](https://github.com/yuriytaranov/waest/actions/workflows/phpunit.yml)

WAEST wraps PSR-7 streams to encrypt and decrypt files in the WhatsApp media format. It supports images, audio, video, and documents. For audio and video, it generates a sidecar of per-chunk authentication tags in the same pass as encryption.

## Installation

WAEST requires PHP 8.1 or later with the OpenSSL and Ctype extensions. In your Composer project, register the GitHub repository and install the `main` branch.

```sh
composer config repositories.waest vcs https://github.com/yuriytaranov/waest.git
composer require yuriytaranov/waest:dev-main "guzzlehttp/psr7:^2.9"
```

The examples use Guzzle PSR-7. You can use any stream that implements `Psr\Http\Message\StreamInterface` from `psr/http-message` 2.x.

## Encrypt and decrypt a document

Generate a fresh 32-byte binary key for each file. Keep the key and media type for decryption. The encrypted payload contains the ciphertext and a 10-byte authentication tag.

```php
<?php
require 'vendor/autoload.php';

use GuzzleHttp\Psr7\Utils;
use Waest\DecryptingStream;
use Waest\EncryptingStream;

$key = random_bytes(32);
$source = Utils::streamFor('Meeting notes');
$encrypted = new EncryptingStream($source, $key, 'DOCUMENT');
$payload = $encrypted->getContents();

$decrypted = new DecryptingStream(Utils::streamFor($payload), $key, 'DOCUMENT');
echo $decrypted->getContents(); // Meeting notes
```

For large files, call `read(65536)` in a loop until `eof()` returns true. The `getContents()` method loads all remaining bytes into a single string.

## Write in chunks and verify a video sidecar

Run this example from the repository root after installing the [test dependencies](#running-the-tests). It uses the public test key and video from the [reference files](tests/fixtures).

```php
<?php
require 'vendor/autoload.php';

use GuzzleHttp\Psr7\Utils;
use Waest\EncryptingStream;

$video = 'tests/fixtures/VIDEO';
$key = file_get_contents($video . '.key');
$source = Utils::streamFor(Utils::tryFopen($video . '.original', 'rb'));
$sink = Utils::streamFor('');
$writer = new EncryptingStream($sink, $key, 'VIDEO');

Utils::copyToStream($source, $writer);
$writer->close(); // Writes the final block and tag. The sink stays open.

$sink->rewind();
if ($sink->getContents() !== file_get_contents($video . '.encrypted')) {
    throw new RuntimeException('Unexpected ciphertext');
}
if ($writer->getSidecar() !== file_get_contents($video . '.sidecar')) {
    throw new RuntimeException('Unexpected sidecar');
}
echo "Ciphertext and all seven sidecar tags match.\n";
```

## How the streams work

[EncryptedStreamDecorator](src/EncryptedStreamDecorator.php) uses [HKDF-SHA256](src/HKDF.php) to derive the IV, encryption key, and MAC key from the media key and type. Each type uses a different HKDF context.

- **Encryption.** [EncryptingStream](src/EncryptingStream.php) processes AES-256-CBC blocks, applies PKCS#7 padding, and appends the first 10 bytes of HMAC-SHA256 over the IV and ciphertext. Choose one direction per instance. Read through EOF for a source, or call `close()` after the last write for a sink.
- **Sidecars.** For `AUDIO` and `VIDEO`, the stream signs overlapping windows of the IV, ciphertext, and final tag. Each window spans up to 65,552 bytes and advances by 65,536 bytes. Call `getSidecar()` after encryption finishes.
- **Decryption.** [DecryptingStream](src/DecryptingStream.php) reads and authenticates the entire input before returning the first plaintext byte. It caches the IV and ciphertext in `php://temp`, which spills to disk for large inputs. After verification, `seek()` works even when the original source cannot rewind. A failed MAC raises a `RuntimeException` on read.

Files created by the earlier HKDF-Expand-only implementation need to be encrypted again from the originals.

## Running the tests

The [locked development dependencies](composer.lock) require PHP 8.4.1 or later. Install them and run PHPUnit from the repository root.

```sh
composer install
vendor/bin/phpunit
```

The suite runs offline after installation. [ReferenceFilesTest](tests/ReferenceFilesTest.php) compares both encryption modes and decryption against the [published test files](tests/fixtures/README.md).

| Media type | Encryption and decryption | Sidecar |
| --- | --- | --- |
| `IMAGE` | Byte-for-byte match | Not applicable |
| `AUDIO` | Byte-for-byte match | Checked against a separate HMAC calculation |
| `VIDEO` | Byte-for-byte match | All 70 bytes match the reference file |
| `DOCUMENT` | Round trip only | Not applicable |

## CLI demo

Run [`php encrypt.php`](encrypt.php) followed by [`php decrypt.php`](decrypt.php) to try the files under `samples/original/`. The demo stores keys beside the encrypted files in `samples/encrypt/` and writes recovered files to `samples/decrypt/`. Use test data only.

## Specification

The [original assignment](docs/assignment.md) describes the media format and project requirements.
