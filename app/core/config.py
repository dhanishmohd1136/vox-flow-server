from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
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
        guest_trusted_origins: Exact storefront origins allowed to send guest writes.
        guest_allow_insecure_local: Opt in to HTTP cookies on a loopback API URL.
        order_quote_key: Independent Fernet key used to secure guest order quotes.
        aws_access_key_id: Tigris access key ID.
        aws_secret_access_key: Tigris private signing key.
        aws_endpoint_url_s3: HTTPS Tigris S3 service origin.
        aws_region: S3 signing region for Tigris.
        tigris_bucket: Private bucket dedicated to uploaded documents.
        document_upload_max_bytes: Maximum bytes per original document.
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
    guest_trusted_origins: tuple[str, ...] = ()
    guest_allow_insecure_local: bool = False
    order_quote_key: SecretStr | None = None
    aws_access_key_id: SecretStr | None = None
    aws_secret_access_key: SecretStr | None = None
    aws_endpoint_url_s3: str = "https://t3.storage.dev"
    aws_region: str = "auto"
    tigris_bucket: str | None = None
    document_upload_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1, le=50 * 1024 * 1024)

    @field_validator("aws_endpoint_url_s3")
    @classmethod
    def validate_tigris_endpoint(cls, value: str) -> str:
        """Require a secure S3 origin so signing credentials travel over HTTPS.

        Args:
            value: Server-configured Tigris S3 endpoint.

        Returns:
            The HTTPS service origin.

        Raises:
            ValueError: The URL uses an unsafe scheme or includes extra components.
        """
        endpoint = urlsplit(value)
        origin = f"https://{endpoint.netloc}"
        if not endpoint.hostname or endpoint.username is not None or value.rstrip("/") != origin:
            raise ValueError("The Tigris S3 endpoint must be an HTTPS origin")
        return origin

    @field_validator("guest_trusted_origins")
    @classmethod
    def validate_guest_origins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Allow only explicitly listed HTTPS or loopback HTTP origins.

        Args:
            values: Storefront origins from the environment.

        Returns:
            The validated origins.

        Raises:
            ValueError: An origin has an unsafe scheme or is not an exact origin.
        """
        try:
            return cls.validate_clerk_origins(values)
        except ValueError:
            raise ValueError("Guest trusted origins must be exact HTTPS or loopback HTTP origins") from None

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
