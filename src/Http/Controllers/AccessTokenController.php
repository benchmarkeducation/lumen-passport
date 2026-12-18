<?php

namespace Dusterio\LumenPassport\Http\Controllers;

use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use Laminas\Diactoros\Response as Psr7Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\HttpFoundation\Response;
use Dusterio\LumenPassport\LumenPassport;

/**
 * Class AccessTokenController
 * @package Dusterio\LumenPassport\Http\Controllers
 */
class AccessTokenController extends \Laravel\Passport\Http\Controllers\AccessTokenController
{
    /**
     * Authorize a client to access the user's account.
     *
     * @param  ServerRequestInterface  $request
     * @param  ResponseInterface|null  $response
     * @return Response
     */
    public function issueToken(ServerRequestInterface $request, ?ResponseInterface $response = null): Response
    {
        $response = $this->withErrorHandling(function () use ($request, $response) {
            $input = (array) $request->getParsedBody();
            $clientId = isset($input['client_id']) ? $input['client_id'] : null;

            // Overwrite password grant at the last minute to add support for customized TTLs
            $this->server->enableGrantType(
                $this->makePasswordGrant(), LumenPassport::tokensExpireIn(null, $clientId)
            );

            return $this->convertResponse(
                $this->server->respondToAccessTokenRequest($request, $response ?: new Psr7Response)
            );
        });

        if ($response->getStatusCode() < 200 || $response->getStatusCode() > 299) {
            return $response;
        }

        $payload = json_decode($response->getContent(), true);

        if (isset($payload['access_token'])) {
            $tokenId = $this->extractTokenId($payload['access_token']);

            $token = $tokenId ? Token::find($tokenId) : null;
            if (!$token instanceof Token) {
                return $response;
            }

            // Keep previous tokens when multiple tokens are allowed, or for client-credentials
            // tokens (no user) where revoking by user would wipe every token of the client.
            if (!LumenPassport::$allowMultipleTokens && !empty($token->user_id)) {
                $this->revokeOrDeleteAccessTokens($token, $tokenId);
            }
        }

        return $response;
    }

    /**
     * Read the jti claim from a JWT issued by our own server (no signature check needed).
     *
     * @param  string $jwt
     * @return string|null
     */
    private function extractTokenId($jwt)
    {
        $segments = explode('.', $jwt);
        if (count($segments) !== 3) {
            return null;
        }

        $claims = json_decode(base64_decode(strtr($segments[1], '-_', '+/')), true);

        return is_array($claims) && isset($claims['jti']) ? $claims['jti'] : null;
    }

    /**
     * Create and configure a Password grant instance.
     *
     * @return \League\OAuth2\Server\Grant\PasswordGrant
     */
    private function makePasswordGrant()
    {
        $grant = new \League\OAuth2\Server\Grant\PasswordGrant(
            app()->make(\Laravel\Passport\Bridge\UserRepository::class),
            app()->make(\Laravel\Passport\Bridge\RefreshTokenRepository::class)
        );

        $grant->setRefreshTokenTTL(Passport::refreshTokensExpireIn());

        return $grant;
    }

    /**
     * Revoke the user's other access tokens for the client.
     *
     * @param  Token $token
     * @param  string $tokenId
     * @return void
     */
    protected function revokeOrDeleteAccessTokens(Token $token, $tokenId)
    {
        $query = Token::where('user_id', $token->user_id)->where('client_id', $token->client_id);

        if ($tokenId) {
            $query->where('id', '<>', $tokenId);
        }

        $query->update(['revoked' => true]);
    }
}
