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
    email: str
    full_name: str | None


async def fetch_clerk_profile(clerk_user_id: str, secret_key: SecretStr | None) -> ClerkProfile:
    """Read profile data using the subject from a verified Clerk session."""
    if not _CLERK_USER_ID.fullmatch(clerk_user_id):
        raise ClerkProfileRejected
    if secret_key is None or not secret_key.get_secret_value().strip():
        raise ClerkProfileUnavailable

    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            response = await client.get(
                f"https://api.clerk.com/v1/users/{clerk_user_id}",
                headers={"Authorization": f"Bearer {secret_key.get_secret_value()}"},
            )
        if response.status_code == 404:
            raise ClerkProfileRejected
        response.raise_for_status()
        user = response.json()
    except (httpx.HTTPError, ValueError):
        raise ClerkProfileUnavailable from None

    if not isinstance(user, dict) or user.get("id") != clerk_user_id:
        raise ClerkProfileUnavailable
    if user.get("banned") or user.get("locked") or user.get("enterprise_account_disabled"):
        raise ClerkProfileRejected

    primary_id = user.get("primary_email_address_id")
    addresses = user.get("email_addresses")
    if not isinstance(primary_id, str) or not primary_id or not isinstance(addresses, list):
        raise ClerkProfileRejected

    for address in addresses:
        if not isinstance(address, dict) or address.get("id") != primary_id:
            continue
        verification = address.get("verification")
        email = address.get("email_address")
        if (
            not isinstance(verification, dict)
            or verification.get("status") != "verified"
            or not isinstance(email, str)
            or not 3 <= len(email) <= 255
            or not re.fullmatch(r"[^\s@]+@[^\s@]+", email)
            or not email.isprintable()
        ):
            raise ClerkProfileRejected
        break
    else:
        raise ClerkProfileRejected

    name_parts = (user.get("first_name"), user.get("last_name"))
    full_name = " ".join(part.strip() for part in name_parts if isinstance(part, str) and part.strip())
    if full_name and not full_name.isprintable():
        raise ClerkProfileUnavailable
    return ClerkProfile(email=email, full_name=full_name[:150].rstrip() or None)
