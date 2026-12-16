<?php

declare(strict_types=1);

namespace LaminasTest\Authentication\Adapter\Http;

use Laminas\Authentication\Adapter\Http\ApacheResolver as Apache;
use Laminas\Authentication\Adapter\Http\Exception\ExceptionInterface;
use Laminas\Authentication\Result;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ApacheResolverTest extends TestCase
{
    /**
     * Path to a valid file
     */
    private string $validPath;

    /**
     * Invalid path; does not exist
     */
    private string $badPath;
    private Apache $apache;
    private string $path;
    private string $digest;

    /**
     * Sets the paths to files used in this test, and creates a shared resolver instance
     * having a valid path.
     */
    #[Override]
    public function setUp(): void
    {
        $this->path      = __DIR__ . '/TestAsset';
        $this->validPath = $this->path . '/htbasic.plaintext';
        $this->digest    = $this->path . '/htdigest';
        $this->apache    = new Apache($this->validPath);
        $this->badPath   = 'invalid path';
    }

    /**
     * Ensures that setFile() works as expected for valid input
     *
     * @return void
     */
    public function testSetFileValid()
    {
        $this->apache->setFile($this->validPath);
        $this->assertEquals($this->validPath, $this->apache->getFile());
    }

    /**
     * Ensures that setFile() works as expected for invalid input
     *
     * @return void
     */
    public function testSetFileInvalid()
    {
        $this->expectException(ExceptionInterface::class);
        $this->expectExceptionMessage('Path not readable');
        $this->apache->setFile($this->badPath);
    }

    /**
     * Ensures that __construct() works as expected for valid input
     *
     * @return void
     */
    public function testConstructValid()
    {
        $apache = new Apache($this->validPath);
        $this->assertEquals($this->validPath, $apache->getFile());
    }

    /**
     * Ensures that __construct() works as expected for invalid input
     *
     * @return void
     */
    public function testConstructInvalid()
    {
        $this->expectException(ExceptionInterface::class);
        $this->expectExceptionMessage('Path not readable');
        new Apache($this->badPath);
    }

    /**
     * @return string[][]
     * @psalm-return array<array-key, array{0: string}>
     */
    public static function providePasswordFiles(): array
    {
        $path = __DIR__ . '/TestAsset';
        return [
            [$path . '/htbasic.plaintext'],
            [$path . '/htbasic.md5'],
            [$path . '/htbasic.sha1'],
            [$path . '/htbasic.crypt'],
            [$path . '/htbasic.bcrypt'],
        ];
    }

    /**
     * Ensure that resolve() works fine with the specified password format
     */
    #[DataProvider('providePasswordFiles')]
    public function testResolveValidBasic(string $file): void
    {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', null, 'password');
        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid());
    }

    /**
     * Ensure that resolve() works fine with the specified password format
     * even if we pass a realm fake string for a basic authentication
     */
    #[DataProvider('providePasswordFiles')]
    public function testResolveValidBasicWithRealm(string $file): void
    {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', 'realm', 'password');
        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid());
    }

    /**
     * Ensure that resolve() failed for not valid users
     */
    #[DataProvider('providePasswordFiles')]
    public function testResolveNoUsers(string $file): void
    {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('foo', null, 'password');
        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
    }

    /**
     * Ensure that resolve() failed for not valid password
     */
    #[DataProvider('providePasswordFiles')]
    public function testResolveNoValidPassword(string $file): void
    {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', null, 'bar');
        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
    }

    /**
     * Ensure that resolve() works fine with the digest password format
     */
    public function testResolveValidDigest(): void
    {
        $this->apache->setFile($this->digest);
        $result = $this->apache->resolve('test', 'auth', 'password');
        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid());
    }

    /**
     * Hashed credential files, the realm needed to read them, and the stored credential itself.
     *
     * The DES crypt entry (htbasic.crypt, "SjPCVdR9pFLD6") is deliberately excluded: a
     * 13-character crypt hash is indistinguishable from a plaintext password, so a fix that
     * only rejects recognizable hash formats cannot cover it.
     *
     * @return array<string, array{0: string, 1: string, 2: string}>
     */
    public static function provideHashedCredentials(): array
    {
        $path = __DIR__ . '/TestAsset';

        return [
            'bcrypt' => [
                $path . '/htbasic.bcrypt',
                'realm',
                '$2y$05$BYMNSHjpDGCMWb9Qpv6z3eGLenGdw9eXmWHBpBDZyCF7YKuKlfqKy',
            ],
            'apr1'   => [
                $path . '/htbasic.md5',
                'realm',
                '$apr1$a.MCgxT6$pqOaHg34Cz4igEf9U128w0',
            ],
            'sha1'   => [
                $path . '/htbasic.sha1',
                'realm',
                '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=',
            ],
            'digest' => [
                $path . '/htdigest',
                'auth',
                'd7409a25bfd8bb8ad87de5f4888398de',
            ],
        ];
    }

    /**
     * Regression (CWE-836): the stored hash must not be accepted verbatim as the Basic
     * password. resolve() currently compares the password to the stored credential before
     * calling ApachePassword::verify(), so a disclosed htpasswd/htdigest file is sufficient
     * to authenticate without knowing the password.
     */
    #[DataProvider('provideHashedCredentials')]
    public function testResolveRejectsStoredHashVerbatimAsPassword(
        string $file,
        string $realm,
        string $storedHash
    ): void {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', $realm, $storedHash);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_CREDENTIAL_INVALID, $result->getCode());
    }

    /**
     * Positive control: the legitimate password still authenticates for these same files,
     * so the regression test cannot pass merely by disabling authentication altogether.
     */
    #[DataProvider('provideHashedCredentials')]
    public function testResolveAcceptsLegitimatePasswordForHashedCredentials(
        string $file,
        string $realm,
        string $storedHash
    ): void {
        $password = 'password';
        $this->assertNotSame($storedHash, $password);

        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', $realm, $password);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid());
        $this->assertSame(Result::SUCCESS, $result->getCode());
        $this->assertSame('test', $result->getIdentity());
    }

    /**
     * Plaintext credentials that merely look like a supported hash format.
     *
     * These codify the deliberate backward-compatibility trade-off: a plaintext
     * htpasswd value whose shape matches a recognized hash format is no longer usable
     * verbatim as a password, because allowing it would re-open the pass-the-hash
     * bypass for genuine hashed entries.
     *
     * @return array<string, array{0: string, 1: string, 2: string}>
     */
    public static function provideHashLookalikePlaintextCredentials(): array
    {
        $path = __DIR__ . '/TestAsset';

        return [
            'apr1'   => [
                $path . '/htbasic.plaintext.apr1lookalike',
                'realm',
                '$apr1$aaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb',
            ],
            'bcrypt' => [
                $path . '/htbasic.plaintext.bcryptlookalike',
                'realm',
                '$2y$05$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            ],
            'sha1'   => [
                $path . '/htbasic.plaintext.sha1lookalike',
                'realm',
                '{SHA}plaintext',
            ],
            'digest' => [
                $path . '/htbasic.plaintext.digestlookalike',
                'realm',
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            ],
        ];
    }

    /**
     * Regression (CWE-836): a plaintext credential shaped like a hash format must not be
     * accepted verbatim, so the hash detector cannot be bypassed by a lookalike entry.
     */
    #[DataProvider('provideHashLookalikePlaintextCredentials')]
    public function testResolveRejectsHashLookalikePlaintextCredentialVerbatim(
        string $file,
        string $realm,
        string $storedCredential
    ): void {
        $this->apache->setFile($file);
        $result = $this->apache->resolve('test', $realm, $storedCredential);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_CREDENTIAL_INVALID, $result->getCode());
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function provideMalformedApr1Passwords(): array
    {
        return [
            'legitimate password'    => ['password'],
            'stored string verbatim' => ['$apr1$broken'],
        ];
    }

    /**
     * A malformed APR1 entry must fail closed: ApachePassword::verify() throws for such a
     * hash, so the exception must be caught rather than escaping or falling through to
     * the legacy plaintext fallback.
     */
    #[DataProvider('provideMalformedApr1Passwords')]
    public function testResolveFailsClosedForMalformedApr1Credential(string $password): void
    {
        $this->apache->setFile(__DIR__ . '/TestAsset/htbasic.md5.malformed');
        $result = $this->apache->resolve('test', 'realm', $password);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_CREDENTIAL_INVALID, $result->getCode());
    }

    /**
     * A 2-field 32-hex digest-shaped credential with an empty realm must fail closed:
     * ApachePassword::verify() throws when the realm is missing, so neither an uncaught
     * exception nor a plaintext fallback may occur.
     */
    public function testResolveFailsClosedFor32HexCredentialWithEmptyRealm(): void
    {
        $storedCredential = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $this->apache->setFile(__DIR__ . '/TestAsset/htbasic.plaintext.digestlookalike');
        $result = $this->apache->resolve('test', '', $storedCredential);

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_CREDENTIAL_INVALID, $result->getCode());
    }

    /**
     * A 3-field (digest-style) entry is never eligible for the legacy plaintext fallback,
     * even when its third field is itself a plaintext password. testResolveValidDigest()
     * is the contrast control for a genuine digest entry.
     */
    public function testResolveRejectsPlaintextCredentialInDigestEntry(): void
    {
        $this->apache->setFile(__DIR__ . '/TestAsset/htdigest.plaintext');
        $result = $this->apache->resolve('test', 'auth', 'password');

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_CREDENTIAL_INVALID, $result->getCode());
    }

    /**
     * A digest-only file queried with a non-matching realm yields FAILURE_IDENTITY_NOT_FOUND:
     * no entry matches, so the credential is never verified against the wrong realm's hash
     * and no plaintext fallback occurs.
     */
    public function testResolveRejectsDigestWithWrongRealm(): void
    {
        $this->apache->setFile($this->digest);
        $result = $this->apache->resolve('test', 'wrong', 'password');

        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());
        $this->assertSame(Result::FAILURE_IDENTITY_NOT_FOUND, $result->getCode());
    }
}
