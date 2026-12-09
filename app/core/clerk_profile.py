import re
from dataclasses import dataclass

import httpx
from pydantic import SecretStr

_CLERK_USER_ID = re.compile(r"user_[A-Za-z0-9]{1,123}")


class ClerkProfileUnavailable(Exception):
    """Clerk profile lookup is unavailable or could not verify the response."""


class ClerkProfileRejected(Exception):
    """The Clerk account does not meet the provisioning requirements."""


@dataclass(frozen=True)
class ClerkProfile:
    """Profile data that the server can safely copy from Clerk.

    Attributes:
        email (str): Verified primary email address.
        full_name (str | None): Display name when Clerk supplies one.
    """

    email: str
    full_name: str | None


async def fetch_clerk_profile(clerk_user_id: str, secret_key: SecretStr | None) -> ClerkProfile:
    """Get the verified primary email and display name for provisioning.

    Args:
        clerk_user_id (str): User ID from a verified Clerk session.
        secret_key (SecretStr | None): Server-only key for the Clerk API.

    Returns:
        ClerkProfile: Verified email and optional display name.

    Raises:
        ClerkProfileRejected: The account is missing, disabled, or has no valid verified email.
        ClerkProfileUnavailable: The server cannot check the profile with Clerk.
    """
    # Validate the user ID before putting it into the Clerk URL.
    if not _CLERK_USER_ID.fullmatch(clerk_user_id):
        raise ClerkProfileRejected
    if secret_key is None:
        raise ClerkProfileUnavailable
    api_key = secret_key.get_secret_value()
    if not api_key.strip():
        raise ClerkProfileUnavailable

    # Keep the server credential on Clerk's fixed host, even if Clerk redirects.
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            response = await client.get(
                f"https://api.clerk.com/v1/users/{clerk_user_id}",
                headers={"Authorization": f"Bearer {api_key}"},
            )
        if response.status_code == 404:
            raise ClerkProfileRejected
        response.raise_for_status()
        user = response.json()
    except (httpx.HTTPError, ValueError):
        # An upstream error can include private details. Expose only its category.
        raise ClerkProfileUnavailable from None

    if not isinstance(user, dict) or user.get("id") != clerk_user_id:
        raise ClerkProfileUnavailable
    if user.get("banned") or user.get("locked") or user.get("enterprise_account_disabled"):
        raise ClerkProfileRejected

    email = _verified_primary_email(user)
    name_parts = []
    for field in ("first_name", "last_name"):
        name = user.get(field)
        if not isinstance(name, str):
            continue
        name = name.strip()
        if name:
            name_parts.append(name)

    full_name = " ".join(name_parts)
    if full_name and not full_name.isprintable():
        raise ClerkProfileUnavailable
    # Trim again after truncating because the cut can land on a space.
    full_name = full_name[:150].rstrip()
    return ClerkProfile(email=email, full_name=full_name or None)


def _verified_primary_email(user: dict[str, object]) -> str:
    """Find the verified primary email required to provision an account.

    Args:
        user (dict[str, object]): Clerk response for the authenticated user.

    Returns:
        str: Verified primary email that fits the database constraints.

    Raises:
        ClerkProfileRejected: The primary email is missing, unverified, or malformed.
    """
    primary_id = user.get("primary_email_address_id")
    addresses = user.get("email_addresses")
    if not isinstance(primary_id, str) or not primary_id or not isinstance(addresses, list):
        raise ClerkProfileRejected

    # Provisioning must use the address Clerk marks as primary.
    for address in addresses:
        if not isinstance(address, dict) or address.get("id") != primary_id:
            continue

        verification = address.get("verification")
        if not isinstance(verification, dict) or verification.get("status") != "verified":
            raise ClerkProfileRejected

        email = address.get("email_address")
        if not isinstance(email, str) or not 3 <= len(email) <= 255:
            raise ClerkProfileRejected
        if not email.isprintable() or not re.fullmatch(r"[^\s@]+@[^\s@]+", email):
            raise ClerkProfileRejected
        return email

    raise ClerkProfileRejected
