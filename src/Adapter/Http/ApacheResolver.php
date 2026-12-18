<?php

declare(strict_types=1);

namespace Laminas\Authentication\Adapter\Http;

use Laminas\Authentication\Result as AuthResult;
use Laminas\Stdlib\ErrorHandler;
use Override;

use function assert;
use function ctype_print;
use function fclose;
use function fgetcsv;
use function fopen;
use function hash_equals;
use function is_readable;
use function is_string;
use function password_get_info;
use function preg_match;
use function str_contains;
use function str_starts_with;

use const E_WARNING;

/**
 * Apache Authentication Resolver
 *
 * @see http://httpd.apache.org/docs/2.2/misc/password_encryptions.html
 */
class ApacheResolver implements ResolverInterface
{
    /**
     * Path to credentials file
     *
     * @var string|null
     */
    protected $file;

    /**
     * Apache password object
     *
     * @deprecated Support for Laminas\Crypt will be removed in version 3 of this component
     *
     * @var ApachePassword|null
     */
    protected $apachePassword;

    /**
     * Constructor
     *
     * @param  string $path Complete filename where the credentials are stored
     */
    public function __construct($path = '')
    {
        if (! empty($path)) {
            $this->setFile($path);
        }
    }

    /**
     * Set the path to the credentials file
     *
     * @param  string $path
     * @return self Provides a fluent interface
     * @throws Exception\InvalidArgumentException If path is not readable.
     */
    public function setFile($path)
    {
        if (empty($path) || ! is_readable($path)) {
            throw new Exception\InvalidArgumentException('Path not readable: ' . $path);
        }
        $this->file = $path;

        return $this;
    }

    /**
     * Returns the path to the credentials file
     *
     * @return string|null
     */
    public function getFile()
    {
        return $this->file;
    }

    /**
     * Returns the Apache Password object
     *
     * @deprecated Support for Laminas\Crypt will be removed in version 3 of this component
     *
     * @return ApachePassword
     */
    protected function getApachePassword()
    {
        if (empty($this->apachePassword)) {
            $this->apachePassword = new ApachePassword();
        }
        return $this->apachePassword;
    }

    /**
     * Resolve credentials
     *
     * @param  string $username Username
     * @param  string $realm    Authentication Realm
     * @param  string $password The password to authenticate
     * @return AuthResult
     * @throws Exception\ExceptionInterface
     */
    #[Override]
    public function resolve($username, $realm, $password = null)
    {
        if (empty($username)) {
            throw new Exception\InvalidArgumentException('Username is required');
        }

        if (! ctype_print($username) || str_contains($username, ':')) {
            throw new Exception\InvalidArgumentException(
                'Username must consist only of printable characters, excluding the colon'
            );
        }

        if (! empty($realm) && (! ctype_print($realm) || str_contains($realm, ':'))) {
            throw new Exception\InvalidArgumentException(
                'Realm must consist only of printable characters, excluding the colon'
            );
        }

        if (empty($password)) {
            throw new Exception\InvalidArgumentException('Password is required');
        }

        // Open file, read through looking for matching credentials
        ErrorHandler::start(E_WARNING);
        $fp    = fopen($this->file, 'r');
        $error = ErrorHandler::stop();
        if (! $fp) {
            throw new Exception\RuntimeException('Unable to open password file: ' . $this->file, 0, $error);
        }

        // No real validation is done on the contents of the password file. The
        // assumption is that we trust the administrators to keep it secure.
        $isDigestEntry = false;
        while (($line = fgetcsv($fp, 512, ':', escape: "\\")) !== false) {
            assert(isset($line[0]));
            if ($line[0] !== $username) {
                continue;
            }

            if (isset($line[2])) {
                if ($line[1] === $realm) {
                    $matchedHash   = $line[2];
                    $isDigestEntry = true;
                    break;
                }
                continue;
            }

            $matchedHash = $line[1];
            break;
        }
        fclose($fp);

        if (! isset($matchedHash)) {
            return new AuthResult(
                AuthResult::FAILURE_IDENTITY_NOT_FOUND,
                null,
                ['Username not found in provided htpasswd file']
            );
        }

        assert(is_string($matchedHash));

        try {
            if (ApachePassword::verify($password, $matchedHash, $username, $realm)) {
                return new AuthResult(AuthResult::SUCCESS, $username);
            }
        } catch (Exception\InvalidArgumentException) {
            // A malformed stored credential must fail closed; never fall through
            // to the legacy plaintext fallback after an exception.
            return new AuthResult(
                AuthResult::FAILURE_CREDENTIAL_INVALID,
                null,
                ['Passwords did not match.']
            );
        }

        // Legacy plaintext password: only for basic (2-field) entries whose stored
        // credential is not in a recognized hash format. Without this gate, a
        // disclosed htpasswd/htdigest file would allow pass-the-hash authentication.
        if (
            ! $isDigestEntry
            && ! self::isHashedCredential($matchedHash)
            && hash_equals($matchedHash, $password)
        ) {
            return new AuthResult(AuthResult::SUCCESS, $username);
        }

        return new AuthResult(AuthResult::FAILURE_CREDENTIAL_INVALID, null, ['Passwords did not match.']);
    }

    /**
     * Determine whether a stored htpasswd/htdigest credential uses a recognized hash
     * format, so that it can never be accepted verbatim as a plaintext password.
     *
     * {SHA} and $apr1$ are prefixes used with Apache-generated passwords using
     * those algorithms, while the 32-hex digest tests for passwords matched by
     * ApachePassword::verify(). password_get_info() allows identifying hashes
     * PHP can identify, and the regex for Argon ensures that if PHP does not
     * support Argon, we can still detect Argon hashes.
     */
    private static function isHashedCredential(string $credential): bool
    {
        return str_starts_with($credential, '{SHA}')
            || str_starts_with($credential, '$apr1$')
            || password_get_info($credential)['algo'] !== null
            || preg_match('/\A\$(?:1|2[abxy]?|5|6|argon2id?|y)\$/', $credential) === 1
            || preg_match('/^[a-f0-9]{32}$/i', $credential) === 1;
    }
}
