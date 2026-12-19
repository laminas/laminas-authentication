<?php

declare(strict_types=1);

namespace LaminasTest\Authentication\Adapter\Http;

use Laminas\Authentication\Adapter\Http;
use Laminas\Authentication\Result;
use Laminas\Http\Request;
use Laminas\Http\Response;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function assert;
use function base64_encode;
use function ceil;
use function count;
use function md5;
use function preg_match;
use function preg_replace;
use function str_repeat;
use function time;
use function var_export;

final class AuthTest extends TestCase
{
    // @codingStandardsIgnoreStart
    /**
     * Path to test files
     *
     * @var string
     */
    protected $_filesPath;

    /**
     * HTTP Basic configuration
     *
     * @var array<string, string>
     */
    protected $_basicConfig;

    /**
     * HTTP Digest configuration
     *
     * @var array<string, string|int>
     */
    protected $_digestConfig;

    /**
     * HTTP Basic Digest configuration
     *
     * @var array<string, string|int>
     */
    protected $_bothConfig;

    /**
     * File resolver setup against with HTTP Basic auth file
     *
     * @var Http\FileResolver
     */
    protected $_basicResolver;

    /**
     * File resolver setup against with HTTP Digest auth file
     *
     * @var Http\FileResolver
     */
    protected $_digestResolver;
    // @codingStandardsIgnoreEnd

    /**
     * Set up test configuration
     */
    #[Override]
    public function setUp(): void
    {
        $this->_filesPath      = __DIR__ . '/TestAsset';
        $this->_basicResolver  = new Http\FileResolver("{$this->_filesPath}/htbasic.1");
        $this->_digestResolver = new Http\FileResolver("{$this->_filesPath}/htdigest.3");
        $this->_basicConfig    = [
            'accept_schemes' => 'basic',
            'realm'          => 'Test Realm',
        ];
        $this->_digestConfig   = [
            'accept_schemes' => 'digest',
            'realm'          => 'Test Realm',
            'digest_domains' => '/ http://localhost/',
            'nonce_timeout'  => 300,
        ];
        $this->_bothConfig     = [
            'accept_schemes' => 'basic digest',
            'realm'          => 'Test Realm',
            'digest_domains' => '/ http://localhost/',
            'nonce_timeout'  => 300,
        ];
    }

    public function testBasicChallenge(): void
    {
        // Trying to authenticate without sending an Authorization header
        // should result in a 401 reply with a Www-Authenticate header, and a
        // false result.

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_bothConfig['realm'] . '"',
        ];

        $data = $this->doAuth('', 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testDigestChallenge(): void
    {
        // Trying to authenticate without sending an Authorization header
        // should result in a 401 reply with a Www-Authenticate header, and a
        // false result.

        // The expected Digest Www-Authenticate header value
        $digest = $this->digestChallenge();

        $data = $this->doAuth('', 'digest');
        $this->checkUnauthorized($data, $digest);
    }

    public function testBothChallenges(): void
    {
        // Trying to authenticate without sending an Authorization header
        // should result in a 401 reply with at least one Www-Authenticate
        // header, and a false result.

        $result  = $status = $headers = null;
        $data    = $this->doAuth('', 'both');
        $result  = $data['result'] ?? null;
        $status  = $data['status'] ?? null;
        $headers = $data['headers'] ?? null;

        // The expected Www-Authenticate header values
        $basic  = 'Basic realm="' . $this->_bothConfig['realm'] . '"';
        $digest = $this->digestChallenge();

        // Make sure the result is false
        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());

        // Verify the status code and the presence of both challenges
        $this->assertEquals(401, $status);
        $this->assertTrue($headers->has('Www-Authenticate'));
        $wwwAuthenticate = $headers->get('Www-Authenticate');
        $this->assertEquals(2, count($wwwAuthenticate));

        // Check to see if the expected challenges match the actual
        $basicFound = $digestFound = false;
        foreach ($wwwAuthenticate as $header) {
            $value = $header->getFieldValue();
            if (preg_match('/^Basic/', $value)) {
                $basicFound = true;
            }
            if (preg_match('/^Digest/', $value)) {
                $digestFound = true;
            }
        }
        $this->assertTrue($basicFound);
        $this->assertTrue($digestFound);
    }

    public function testBasicAuthValidCreds(): void
    {
        // Attempt Basic Authentication with a valid username and password

        $data = $this->doAuth('Basic ' . base64_encode('Bryce:ThisIsNotMyPassword'), 'basic');
        $this->checkOK($data);
    }

    public function testBasicAuthCanValidateCredentialsThatContainAColon(): void
    {
        // Attempt Basic Authentication with a valid username and a password that contains a colon
        $data = $this->doAuth('Basic ' . base64_encode('Colon:PasswordWith:Colon'), 'basic');
        $this->checkOK($data);
    }

    public function testBasicAuthBadCreds(): void
    {
        // Ensure that credentials containing invalid characters are treated as
        // a bad username or password.

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_basicConfig['realm'] . '"',
        ];

        $data = $this->doAuth('Basic ' . base64_encode("Bad\tChars:In:Creds"), 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testBasicAuthBadUser(): void
    {
        // Attempt Basic Authentication with a nonexistent username and
        // password

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_basicConfig['realm'] . '"',
        ];

        $data = $this->doAuth('Basic ' . base64_encode('Nobody:NotValid'), 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testBasicAuthBadPassword(): void
    {
        // Attempt Basic Authentication with a valid username, but invalid
        // password

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_basicConfig['realm'] . '"',
        ];

        $data = $this->doAuth('Basic ' . base64_encode('Bryce:Invalid'), 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testBasicAuthTokenIsNotBasicAuthToken(): void
    {
        // Attempt Basic Authentication with missing credentials causing
        // extracting the Basic Auth token to fail.

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_basicConfig['realm'] . '"',
        ];

        $data = $this->doAuth('Basic', 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testBasicAuthTokenIsNotBase64(): void
    {
        // Attempt Basic Authentication with empty credentials causing
        // decoding the Basic Auth token to fail.

        // The expected Basic Www-Authenticate header value
        $basic = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_basicConfig['realm'] . '"',
        ];

        $data = $this->doAuth('Basic ', 'basic');
        $this->checkUnauthorized($data, $basic);
    }

    public function testDigestAuthValidCreds(): void
    {
        // Attempt Digest Authentication with a valid username and password

        $data = $this->doAuth($this->digestReply('Bryce', 'ThisIsNotMyPassword'), 'digest');
        $this->checkOK($data);
    }

    public function testDigestAuthDefaultAlgo(): void
    {
        // If the client omits the aglorithm argument, it should default to MD5,
        // and work just as above

        $cauth = $this->digestReply('Bryce', 'ThisIsNotMyPassword');
        $cauth = preg_replace('/algorithm="MD5", /', '', $cauth);
        assert($cauth !== null);

        $data = $this->doAuth($cauth, 'digest');
        $this->checkOK($data);
    }

    public function testDigestAuthQuotedNC(): void
    {
        // The nonce count isn't supposed to be quoted, but apparently some
        // clients do anyway.

        $cauth = $this->digestReply('Bryce', 'ThisIsNotMyPassword');
        $cauth = preg_replace('/nc=00000001/', 'nc="00000001"', $cauth);
        assert($cauth !== null);

        $data = $this->doAuth($cauth, 'digest');
        $this->checkOK($data);
    }

    public function testDigestAuthBadCreds(): void
    {
        // Attempt Digest Authentication with a bad username and password

        // The expected Digest Www-Authenticate header value
        $digest = $this->digestChallenge();

        $data = $this->doAuth($this->digestReply('Nobody', 'NotValid'), 'digest');
        $this->checkUnauthorized($data, $digest);
    }

    public function testDigestAuthBadCreds2(): void
    {
        // Formerly, a username with invalid characters would result in a 400
        // response, but now should result in 401 response.

        // The expected Digest Www-Authenticate header value
        $digest = $this->digestChallenge();

        $data = $this->doAuth($this->digestReply('Bad:chars', 'NotValid'), 'digest');
        $this->checkUnauthorized($data, $digest);
    }

    public function testDigestAuthDifferentRealm(): void
    {
        // A user with valid Digest credentials for a specific realm should not be able
        // to authenticate if the configured realm ('Test Realm' in this case) does not match.
        $data = $this->doAuth($this->digestReply('Bryce', 'ThisIsNotMyPassword', realm: 'Other Realm'), 'digest');

        $digest = $this->digestChallenge();
        $this->checkUnauthorized($data, $digest);
    }

    public function testDigestTampered(): void
    {
        // Create the tampered header value
        $tampered = $this->digestReply('Bryce', 'ThisIsNotMyPassword');
        $tampered = preg_replace(
            '/ nonce="[a-fA-F0-9]{32}", /',
            ' nonce="' . str_repeat('0', 32) . '", ',
            $tampered
        );
        assert($tampered !== null);

        // The expected Digest Www-Authenticate header value
        $digest = $this->digestChallenge();

        $data = $this->doAuth($tampered, 'digest');
        $this->checkUnauthorized($data, $digest);
    }

    /**
     * A digest-uri directive matching both the path and the query string of the
     * Request-URI must be accepted.
     */
    public function testDigestAuthMatchingPathAndQuery(): void
    {
        $requestUri = 'http://localhost/admin?action=view&id=1';
        $uri        = '/admin?action=view&id=1';

        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', $uri),
            'digest',
            $requestUri
        );
        $this->checkOK($data);
    }

    /**
     * An absolute digest-uri directive that designates the same resource as the
     * Request-URI must be accepted.
     */
    public function testDigestAuthMatchingAbsoluteUri(): void
    {
        $requestUri = 'http://localhost/admin?action=view';
        $uri        = 'http://localhost/admin?action=view';

        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', $uri),
            'digest',
            $requestUri
        );
        $this->checkOK($data);
    }

    /**
     * RFC 2617 section 3.2.2.5 / RFC 7616 section 3.4.6 require the server to
     * assure that the uri directive designates the same resource as the
     * Request-Line, and to return 400 Bad Request otherwise. A captured header
     * must not be replayable against a different resource without knowing HA1.
     */
    #[DataProvider('provideNonMatchingDigestUris')]
    public function testDigestAuthRejectsUriNotMatchingRequestUri(string $requestUri, string $uri): void
    {
        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', $uri),
            'digest',
            $requestUri
        );
        $this->checkBadRequest($data);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     * @psalm-return array<string, array{0: string, 1: string}>
     */
    public static function provideNonMatchingDigestUris(): array
    {
        return [
            'mismatched query string'      => [
                'http://localhost/admin?action=delete&id=2',
                '/admin?action=view&id=1',
            ],
            'omitted query string'         => [
                'http://localhost/admin?action=view&id=1',
                '/admin',
            ],
            'unexpected query string'      => [
                'http://localhost/admin',
                '/admin?action=delete',
            ],
            'mismatched host (absolute)'   => [
                'http://localhost/admin',
                'http://other.example/admin',
            ],
            'mismatched scheme (absolute)' => [
                'http://localhost/admin',
                'https://localhost/admin',
            ],
            'mismatched port (absolute)'   => [
                'http://localhost/admin',
                'http://localhost:8080/admin',
            ],
            'scheme-relative authority'    => [
                'http://localhost/admin',
                '//other.example/admin',
            ],
            'uri with fragment'            => [
                'http://localhost/admin',
                '/admin#section',
            ],
            'malformed uri'                => [
                'http://localhost/admin',
                'http://[::1',
            ],
        ];
    }

    /**
     * URI-equivalence hardening: equivalent spellings of the same resource must
     * still be accepted by the URI binding check.
     */
    #[DataProvider('provideMatchingDigestUriHardeningCases')]
    public function testDigestAuthAcceptsEquivalentUriSpellings(string $requestUri, string $uri): void
    {
        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', $uri),
            'digest',
            $requestUri
        );
        $this->checkOK($data);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     * @psalm-return array<string, array{0: string, 1: string}>
     */
    public static function provideMatchingDigestUriHardeningCases(): array
    {
        return [
            'absolute uri with explicit default port' => [
                'http://localhost/admin?x=1',
                'http://localhost:80/admin?x=1',
            ],
            'case-insensitive host'                   => [
                'http://LOCALHOST/admin',
                'http://localhost/admin',
            ],
            'case-insensitive scheme (client)'        => [
                'http://localhost/admin',
                'HTTP://localhost/admin',
            ],
            'case-insensitive scheme (request)'       => [
                'HTTP://localhost/admin',
                'http://localhost/admin',
            ],
            'origin-form request-target'              => [
                '/admin?action=view&id=1',
                '/admin?action=view&id=1',
            ],
            'absolute uri without explicit path'      => [
                'http://localhost/',
                'http://localhost',
            ],
            'matching userinfo'                       => [
                'http://user@localhost/admin',
                'http://user@localhost/admin',
            ],
            'port zero normalises to default port'    => [
                'http://localhost/admin',
                'http://localhost:0/admin',
            ],
            'asterisk-form request-target'            => [
                '*',
                '*',
            ],
        ];
    }

    /**
     * URI-equivalence hardening: spellings that do not designate the requested
     * resource must be rejected with 400.
     */
    #[DataProvider('provideNonMatchingDigestUriHardeningCases')]
    public function testDigestAuthRejectsNonEquivalentUriSpellings(string $requestUri, string $uri): void
    {
        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', $uri),
            'digest',
            $requestUri
        );
        $this->checkBadRequest($data);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     * @psalm-return array<string, array{0: string, 1: string}>
     */
    public static function provideNonMatchingDigestUriHardeningCases(): array
    {
        return [
            // UriFactory throws the parent InvalidArgumentException for an
            // unregistered scheme (the RED suite only covers the subclass).
            'unregistered scheme' => [
                'http://localhost/admin',
                'ftp://localhost/admin',
            ],
            // Gap A: a scheme asserted without an authority must not skip the
            // authority checks.
            'scheme asserted without authority' => [
                'http://localhost/admin',
                'http:/admin',
            ],
            'empty query on client uri'         => [
                'http://localhost/admin',
                '/admin?',
            ],
            'empty query on request uri'        => [
                'http://localhost/admin?',
                '/admin',
            ],
            'unexpected userinfo'               => [
                'http://localhost/admin',
                'http://user@localhost/admin',
            ],
        ];
    }

    /**
     * URI binding must be unconditional with respect to the algorithm/qop
     * directives. A valid header for one resource must not be replayable
     * against another resource by changing those directives.
     */
    public function testDigestAuthRejectsUriMismatchWhenAlgorithmDirectiveIsRemoved(): void
    {
        $header = $this->digestReply('Bryce', 'ThisIsNotMyPassword', '/admin?action=view');
        $header = preg_replace('/algorithm="MD5", /', '', $header);
        assert($header !== null);

        $data = $this->doAuth($header, 'digest', 'http://localhost/admin?action=delete');
        $this->checkBadRequest($data);
    }

    public function testDigestAuthRejectsUriMismatchWhenAlgorithmIsSha256(): void
    {
        $header = $this->digestReply('Bryce', 'ThisIsNotMyPassword', '/admin?action=view');
        $header = preg_replace('/algorithm="MD5"/', 'algorithm="SHA-256"', $header);
        assert($header !== null);

        $data = $this->doAuth($header, 'digest', 'http://localhost/admin?action=delete');
        $this->checkBadRequest($data);
    }

    /**
     * A URI that does not designate the requested resource must be reported
     * through the same 400 path used for any other malformed header.
     */
    public function testDigestAuthUriMismatchProducesUncategorizedFailure(): void
    {
        $data = $this->doAuth(
            $this->digestReply('Bryce', 'ThisIsNotMyPassword', '/admin?action=delete'),
            'digest',
            'http://localhost/admin?action=view'
        );

        $this->checkBadRequest($data);

        $result = $data['result'];
        $this->assertInstanceOf(Result::class, $result);
        $this->assertSame(Result::FAILURE_UNCATEGORIZED, $result->getCode());
        $this->assertSame(['Invalid Authorization header format'], $result->getMessages());
    }

    public function testBadSchemeRequest(): void
    {
        // Sending a request for an invalid authentication scheme should result
        // in a 400 Bad Request response.

        $data = $this->doAuth('Invalid ' . base64_encode('Nobody:NotValid'), 'basic');
        $this->checkBadRequest($data);
    }

    public function testBadDigestRequest(): void
    {
        // If any of the individual parts of the Digest Authorization header
        // are bad, it results in a 400 Bad Request. But that's a lot of
        // possibilities, so we're just going to pick one for now.
        $bad = $this->digestReply('Bryce', 'ThisIsNotMyPassword');
        $bad = preg_replace(
            '/realm="([^"]+)"/', // cut out the realm
            '',
            $bad
        );
        assert($bad !== null);

        $data = $this->doAuth($bad, 'digest');
        $this->checkBadRequest($data);
    }

    /**
     * check if response is validated
     */
    public function testBadDigestResponse(): void
    {
        $bad = $this->digestReply('Bryce', 'ThisIsNotMyPassword');
        $bad = preg_replace(
            '/response="([^"]+)"/', // cut out the realm
            'response="foobar"',
            $bad
        );
        assert($bad !== null);

        $data = $this->doAuth($bad, 'both');
        $this->checkBadRequest($data);
    }

    /**
     * Acts like a client sending the given Authenticate header value.
     *
     * @param  string $clientHeader Authenticate header value
     * @param  string $scheme       Which authentication scheme to use
     * @param  string $requestUri   URI of the request to authenticate
     * @return array Containing the result, response headers, and the status
     */
    protected function doAuth($clientHeader, $scheme, string $requestUri = 'http://localhost/')
    {
        // Set up stub request and response objects
        $request  = new Request();
        $response = new Response();
        $response->setStatusCode(200);

        // Set stub method return values
        $request->setUri($requestUri);
        $request->setMethod('GET');

        $headers = $request->getHeaders();
        $headers->addHeaderLine('Authorization', $clientHeader);
        $headers->addHeaderLine('User-Agent', 'PHPUnit');

        // Select an Authentication scheme
        $use = match ($scheme) {
            'basic' => $this->_basicConfig,
            'digest' => $this->_digestConfig,
            default => $this->_bothConfig,
        };

        // Create the HTTP Auth adapter
        $a = new Http($use);
        $a->setBasicResolver($this->_basicResolver);
        $a->setDigestResolver($this->_digestResolver);

        // Send the authentication request
        $a->setRequest($request);
        $a->setResponse($response);
        $result = $a->authenticate();

        return [
            'result'  => $result,
            'status'  => $response->getStatusCode(),
            'headers' => $response->getHeaders(),
        ];
    }

    /**
     * Constructs a local version of the digest challenge we expect to receive
     *
     * @return string[]
     * @psalm-return array{type: string, realm: string, domain: string}
     */
    protected function digestChallenge(): array
    {
        return [
            'type'   => 'Digest ',
            'realm'  => 'realm="' . $this->_digestConfig['realm'] . '"',
            'domain' => 'domain="' . $this->_bothConfig['digest_domains'] . '"',
        ];
    }

    /**
     * Constructs a client digest Authorization header
     *
     * @param  string      $uri   Value of the uri directive (also used for A2)
     * @param  null|string $realm Realm the client claims; defaults to the configured one
     */
    protected function digestReply(string $user, string $pass, string $uri = '/', ?string $realm = null): string
    {
        $nc       = '00000001';
        $timeout  = ((int) ceil(time() / 300)) * 300;
        $nonce    = md5($timeout . ':PHPUnit:Laminas\Authentication\Adapter\Http');
        $opaque   = md5('Opaque Data:Laminas\\Authentication\\Adapter\\Http');
        $cnonce   = md5('cnonce');
        $realm    = $realm ?? $this->_digestConfig['realm'];
        $response = md5(md5($user . ':' . $realm . ':' . $pass) . ":$nonce:$nc:$cnonce:auth:"
                  . md5('GET:' . $uri));
        return 'Digest '
               . 'username="Bryce", '
               . 'realm="' . $realm . '", '
               . 'nonce="' . $nonce . '", '
               . 'uri="' . $uri . '", '
               . 'response="' . $response . '", '
               . 'algorithm="MD5", '
               . 'cnonce="' . $cnonce . '", '
               . 'opaque="' . $opaque . '", '
               . 'qop="auth", '
               . 'nc=' . $nc;
    }

    /**
     * Checks for an expected 401 Unauthorized response
     *
     * @param  array  $data     Authentication results
     * @param  array  $expected Expected Www-Authenticate header value
     * @return void
     * @psalm-param array<string, string> $expected
     */
    protected function checkUnauthorized($data, $expected)
    {
        $result  = $data['result'] ?? null;
        $status  = $data['status'] ?? null;
        $headers = $data['headers'] ?? null;

        // Make sure the result is false
        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());

        // Verify the status code and the presence of the challenge
        $this->assertEquals(401, $status);
        $this->assertTrue($headers->has('Www-Authenticate'));

        // Check to see if the expected challenge matches the actual
        $headers = $headers->get('Www-Authenticate');
        $this->assertInstanceOf('ArrayIterator', $headers);
        $this->assertEquals(1, count($headers));
        $header = $headers[0]->getFieldValue();
        $this->assertStringContainsString($expected['type'], $header, $header);
        $this->assertStringContainsString($expected['realm'], $header, $header);
        if (isset($expected['domain'])) {
            $this->assertStringContainsString($expected['domain'], $header, $header);
            $this->assertStringContainsString('algorithm="MD5"', $header, $header);
            $this->assertStringContainsString('qop="auth"', $header, $header);
            $this->assertMatchesRegularExpression('/nonce="[a-fA-F0-9]{32}"/', $header, $header);
            $this->assertMatchesRegularExpression('/opaque="[a-fA-F0-9]{32}"/', $header, $header);
        }
    }

    /**
     * Checks for an expected 200 OK response
     *
     * @param  array $data Authentication results
     * @return void
     */
    protected function checkOK($data)
    {
        $result = $data['result'] ?? null;
        $status = $data['status'] ?? null;

        // Make sure the result is true
        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid(), var_export($result, true));

        // Verify we got a 200 response
        $this->assertEquals(200, $status);
    }

    /**
     * Checks for an expected 400 Bad Request response
     *
     * @param  array $data Authentication results
     * @return void
     */
    protected function checkBadRequest($data)
    {
        $result = $data['result'] ?? null;
        $status = $data['status'] ?? null;

        // Make sure the result is false
        $this->assertInstanceOf(Result::class, $result);
        $this->assertFalse($result->isValid());

        // Make sure it set the right HTTP code
        $this->assertEquals(400, $status);
    }

    public function testBasicAuthValidCredsWithCustomIdentityObjectResolverReturnsAuthResult(): void
    {
        $this->_basicResolver = new TestAsset\BasicAuthObjectResolver();

        $result = $this->doAuth('Basic ' . base64_encode('Bryce:ThisIsNotMyPassword'), 'basic');
        $result = $result['result'];

        $this->assertInstanceOf(Result::class, $result);
        $this->assertTrue($result->isValid());
    }

    public function testBasicAuthInvalidCredsWithCustomIdentityObjectResolverReturnsUnauthorizedResponse(): void
    {
        $this->_basicResolver = new TestAsset\BasicAuthObjectResolver();
        $data                 = $this->doAuth('Basic ' . base64_encode('David:ThisIsNotMyPassword'), 'basic');

        $expected = [
            'type'  => 'Basic ',
            'realm' => 'realm="' . $this->_bothConfig['realm'] . '"',
        ];

        $this->checkUnauthorized($data, $expected);
    }
}
