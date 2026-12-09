from json import JSONDecodeError

import jwt
from jwt.exceptions import (
    InvalidKeyError,
    InvalidTokenError,
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKError,
    PyJWKSetError,
)

from app.core.config import Settings


class ClerkUnavailable(Exception):
    """Clerk signing keys are unavailable or verification is unconfigured."""


class ClerkVerifier:
    """Verify Clerk session tokens against the server's trusted settings.

    Attributes:
        issuer (str | None): Expected Clerk instance that issued the token.
        authorized_parties (frozenset[str]): Frontend origins allowed to obtain tokens.
        audience (str | None): Expected recipient when configured.
        keys (jwt.PyJWKClient | None): Signing key cache, shared across requests.
    """

    def __init__(self, settings: Settings) -> None:
        """Set up the trusted issuer, origins, and signing key cache.

        Args:
            settings (Settings): Authentication settings from the server environment.
        """
        self.issuer = settings.clerk_issuer
        self.authorized_parties = frozenset(settings.clerk_authorized_parties)
        self.audience = settings.clerk_audience or None
        self.keys: jwt.PyJWKClient | None = None

        # Without trusted settings, verification is unavailable.
        if not self.issuer or not settings.clerk_jwks_url or not self.authorized_parties:
            return

        # PyJWT caches public keys and limits repeated refreshes for unknown key IDs.
        self.keys = jwt.PyJWKClient(
            settings.clerk_jwks_url,
            lifespan=300,
            timeout=3,
            cooldown_duration=10,
        )

    def verify(self, token: str) -> str:
        """Check a Clerk session token and read its verified user ID.

        Args:
            token (str): Session token sent in an Authorization header.

        Returns:
            str: Clerk user ID from the signed token.

        Raises:
            ClerkUnavailable: Verification is unconfigured or signing keys are unavailable.
            InvalidTokenError: The token is expired, malformed, or fails verification.
        """
        if self.keys is None:
            raise ClerkUnavailable

        # The header only selects a key. The token is trusted after signature verification.
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":
            raise InvalidTokenError

        key_id = header.get("kid")
        if not isinstance(key_id, str) or not key_id:
            raise InvalidTokenError

        try:
            key = self.keys.get_signing_key(key_id)
        except (
            PyJWKClientConnectionError,
            PyJWKError,
            PyJWKSetError,
            JSONDecodeError,
            UnicodeError,
        ):
            # A failed fetch or unusable key set is a service failure.
            raise ClerkUnavailable from None
        except PyJWKClientError:
            # PyJWT found no matching key in the available key set.
            raise InvalidTokenError from None

        if key.algorithm_name != "RS256":
            raise InvalidTokenError

        # Decode verifies the signature, issuer, time limits, and configured audience.
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={"require": ["iss", "sub", "exp", "nbf", "azp", "sid"]},
            )
        except InvalidKeyError:
            raise ClerkUnavailable from None
        except (TypeError, ValueError, OverflowError):
            raise InvalidTokenError from None

        # The authorized party is the frontend origin that obtained the token.
        origin = claims["azp"]
        if not isinstance(origin, str) or origin not in self.authorized_parties:
            raise InvalidTokenError

        clerk_user_id = claims["sub"]
        session_id = claims["sid"]
        if not clerk_user_id.strip():
            raise InvalidTokenError
        if not isinstance(session_id, str) or not session_id.strip():
            raise InvalidTokenError
        if claims.get("sts", "active") != "active":
            raise InvalidTokenError

        return clerk_user_id
