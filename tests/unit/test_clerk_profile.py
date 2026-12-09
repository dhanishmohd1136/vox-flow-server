import httpx
import pytest
from pydantic import SecretStr

from app.core.clerk_profile import (
    ClerkProfile,
    ClerkProfileRejected,
    ClerkProfileUnavailable,
    fetch_clerk_profile,
)

SUBJECT = "user_fixture"
FAKE_SECRET = "synthetic-api-credential"


@pytest.fixture
def clerk_response(monkeypatch):
    """Provide a mocked Clerk transport and record its HTTP requests."""
    native_client = httpx.AsyncClient

    def patch_transport(handler):
        """Install the supplied Clerk response handler and return the request log."""
        seen = []

        def handle(request):
            """Record the outgoing request before calling the test handler."""
            seen.append(request)
            return handler(request)

        def mock_client(**kwargs):
            """Build an HTTP client that uses the mock transport."""
            return native_client(transport=httpx.MockTransport(handle), **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", mock_client)
        return seen

    return patch_transport


@pytest.fixture
def profile():
    """Provide a Clerk profile with verified primary and secondary email addresses."""
    return {
        "id": SUBJECT,
        "first_name": " Ada ",
        "last_name": "Lovelace",
        "primary_email_address_id": "idn_primary",
        "email_addresses": [
            {
                "id": "idn_secondary",
                "email_address": "secondary@example.test",
                "verification": {"status": "verified"},
            },
            {
                "id": "idn_primary",
                "email_address": "primary@example.test",
                "verification": {"status": "verified"},
            },
        ],
    }


@pytest.mark.asyncio
async def test_clerk_profile_uses_trusted_endpoint_and_verified_primary_email(clerk_response, profile):
    """Use Clerk's trusted endpoint and select the verified primary email."""
    requests = clerk_response(lambda request: httpx.Response(200, json=profile))

    assert await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET)) == ClerkProfile(
        email="primary@example.test",
        full_name="Ada Lovelace",
    )
    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert str(requests[0].url) == f"https://api.clerk.com/v1/users/{SUBJECT}"
    assert requests[0].headers["Authorization"] == f"Bearer {FAKE_SECRET}"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 429, 500, 302])
async def test_clerk_profile_hides_failed_upstream_response(clerk_response, status):
    """Redact upstream failures and avoid following redirects."""
    requests = clerk_response(
        lambda request: httpx.Response(
            status,
            text=FAKE_SECRET,
            headers={"Location": "https://other.example.test/"},
        )
    )

    with pytest.raises(ClerkProfileUnavailable) as error:
        await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))

    assert len(requests) == 1
    assert FAKE_SECRET not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.asyncio
async def test_clerk_profile_timeout_does_not_disclose_details(clerk_response):
    """Hide private provider details when a profile request times out."""
    def timeout(request):
        """Simulate a Clerk read timeout with a sensitive error message."""
        raise httpx.ReadTimeout(FAKE_SECRET)

    clerk_response(timeout)
    with pytest.raises(ClerkProfileUnavailable) as error:
        await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))

    assert FAKE_SECRET not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.asyncio
@pytest.mark.parametrize("verification", [None, {"status": "unverified"}])
async def test_clerk_profile_rejects_unverified_primary_even_with_verified_secondary(
    clerk_response, profile, verification
):
    """Reject an unverified primary email even when a secondary email is verified."""
    profile["email_addresses"][1]["verification"] = verification
    clerk_response(lambda request: httpx.Response(200, json=profile))

    with pytest.raises(ClerkProfileRejected):
        await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))


@pytest.mark.asyncio
@pytest.mark.parametrize("primary", [None, "missing"])
async def test_clerk_profile_rejects_missing_primary(clerk_response, profile, primary):
    """Reject profiles with a missing primary email reference."""
    profile["primary_email_address_id"] = primary
    clerk_response(lambda request: httpx.Response(200, json=profile))

    with pytest.raises(ClerkProfileRejected):
        await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))


@pytest.mark.asyncio
async def test_clerk_profile_rejects_mismatched_identity(clerk_response, profile):
    """Reject a profile whose Clerk ID differs from the signed session subject."""
    profile["id"] = "user_other"
    clerk_response(lambda request: httpx.Response(200, json=profile))

    with pytest.raises(ClerkProfileUnavailable):
        await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))


@pytest.mark.asyncio
async def test_clerk_profile_shortens_names_to_fit_user_schema(clerk_response, profile):
    """Limit the display name to the database column's length."""
    profile["last_name"] = "a" * 150
    clerk_response(lambda request: httpx.Response(200, json=profile))

    result = await fetch_clerk_profile(SUBJECT, SecretStr(FAKE_SECRET))

    assert result.full_name == f"Ada {'a' * 146}"


@pytest.mark.asyncio
async def test_clerk_profile_does_not_contact_provider_without_valid_configuration(clerk_response):
    """Reject unusable IDs and missing credentials before making an HTTP request."""
    requests = clerk_response(lambda request: pytest.fail("Unexpected provider request"))

    with pytest.raises(ClerkProfileUnavailable):
        await fetch_clerk_profile(SUBJECT, None)
    with pytest.raises(ClerkProfileRejected):
        await fetch_clerk_profile("user_unsupported/path", SecretStr(FAKE_SECRET))

    assert not requests
