import pytest

from app.api.auth import ClerkIdentity, require_clerk_identity
from app.main import app

TENANTS = "/api/v1/tenants"
VALID_WORKSPACE = {"name": "Example Shop", "slug": "example-shop"}


def test_tenant_creation_requires_bearer_token(client):
    """Reject signed-out workspace creation with the existing bearer challenge."""
    response = client.post(TENANTS, json=VALID_WORKSPACE)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    ("details", "field"),
    [
        ({"name": "  "}, "name"),
        ({"name": "x" * 151}, "name"),
        ({"name": "a\x00b"}, "name"),
        ({"slug": "a--b"}, "slug"),
        ({"slug": "Invalid Name"}, "slug"),
        ({"slug": "x" * 101}, "slug"),
        ({"owner_id": "untrusted"}, "owner_id"),
        ({"role": "admin"}, "role"),
    ],
)
def test_tenant_creation_validates_write_fields(client, monkeypatch, details, field):
    """Reject invalid fields and client-selected ownership before any database write."""
    def verified_identity() -> ClerkIdentity:
        """Supply a synthetic verified user for the validation request."""
        return ClerkIdentity(clerk_user_id="user_TestWorkspace")

    monkeypatch.setitem(app.dependency_overrides, require_clerk_identity, verified_identity)
    response = client.post(TENANTS, json={**VALID_WORKSPACE, **details})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", field]
