import pytest


@pytest.mark.integration
def test_database_connection(client):

    """Verify that the health endpoint can query PostgreSQL as the runtime login."""
    response = client.get("/health/db")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "healthy"
    assert data["database"] == "connected"