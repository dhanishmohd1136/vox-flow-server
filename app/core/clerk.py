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
    def __init__(self, settings: Settings) -> None:
        self.issuer = settings.clerk_issuer
        self.authorized_parties = frozenset(settings.clerk_authorized_parties)
        self.audience = settings.clerk_audience or None
        self.keys = (
            jwt.PyJWKClient(settings.clerk_jwks_url, lifespan=300, timeout=3, cooldown_duration=10)
            if self.issuer and settings.clerk_jwks_url and self.authorized_parties
            else None
        )

    def verify(self, token: str) -> str:
        if self.keys is None:
            raise ClerkUnavailable

        header = jwt.get_unverified_header(token)
        key_id = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(key_id, str) or not key_id:
            raise InvalidTokenError

        try:
            key = self.keys.get_signing_key(key_id)
        except (PyJWKClientConnectionError, PyJWKError, PyJWKSetError, JSONDecodeError, UnicodeError):
            raise ClerkUnavailable from None
        except PyJWKClientError:
            raise InvalidTokenError from None

        if key.algorithm_name != "RS256":
            raise InvalidTokenError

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

        origin, subject, session_id = claims["azp"], claims["sub"], claims["sid"]
        if (
            not isinstance(origin, str)
            or origin not in self.authorized_parties
            or not subject.strip()
            or not isinstance(session_id, str)
            or not session_id.strip()
            or claims.get("sts", "active") != "active"
        ):
            raise InvalidTokenError
        return subject
