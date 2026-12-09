from pathlib import Path
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Load server settings and hide private values in validation errors.

    Attributes:
        supabase_url (str | None): Supabase API URL.
        supabase_publishable_key (str | None): Public Supabase API key.
        supabase_secret_key (SecretStr | None): Private Supabase API key.
        database_url (SecretStr | None): DSN for the restricted database login.
        clerk_issuer (str | None): Expected issuer of Clerk session tokens.
        clerk_jwks_url (str | None): HTTPS URL for Clerk's public signing keys.
        clerk_authorized_parties (tuple[str, ...]): Exact allowed frontend origins.
        clerk_audience (str | None): Expected audience of Clerk session tokens.
        clerk_secret_key (SecretStr | None): Server credential for the Clerk API.
    """

    supabase_url: str | None = None
    supabase_publishable_key: str | None = None
    supabase_secret_key: SecretStr | None = None
    database_url: SecretStr | None = None
    clerk_issuer: str | None = None
    clerk_jwks_url: str | None = None
    clerk_authorized_parties: tuple[str, ...] = ()
    clerk_audience: str | None = None
    clerk_secret_key: SecretStr | None = None

    @field_validator("clerk_issuer", "clerk_jwks_url")
    @classmethod
    def validate_clerk_url(cls, value: str | None) -> str | None:
        """Accept only secure URLs for the issuer and signing keys.

        Args:
            value (str | None): Clerk URL from the environment.

        Returns:
            str | None: The unchanged URL, or None when unset.

        Raises:
            ValueError: The URL is invalid or uses an unsafe format.
        """
        if value is None:
            return None

        parsed = urlsplit(value)
        has_credentials = parsed.username is not None
        if parsed.scheme != "https" or not parsed.hostname or has_credentials or parsed.fragment:
            raise ValueError("Clerk URLs must use HTTPS without credentials or fragments")
        return value

    @field_validator("clerk_authorized_parties")
    @classmethod
    def validate_clerk_origins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Validate the exact frontend origins allowed in Clerk tokens.

        Args:
            values (tuple[str, ...]): Allowed origins from the environment.

        Returns:
            tuple[str, ...]: The unchanged list of origins.

        Raises:
            ValueError: An origin is invalid or insecure outside the local machine.
        """
        for value in values:
            parsed = urlsplit(value)
            exact_origin = f"{parsed.scheme}://{parsed.netloc}"
            is_local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
            uses_valid_scheme = parsed.scheme == "https" or (parsed.scheme == "http" and is_local)

            # The token's azp must match an origin exactly, including any port.
            has_credentials = parsed.username is not None
            if not uses_valid_scheme or not parsed.hostname or has_credentials or value != exact_origin:
                raise ValueError("Clerk authorized parties must be exact HTTPS or local HTTP origins")
        return values

    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )
