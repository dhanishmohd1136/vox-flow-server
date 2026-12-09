import pytest


@pytest.mark.integration
def test_health_endpoint(client):

    """Verify that the API process reports a healthy status."""
    response = client.get("/health")

    assert response.status_code == 200


@pytest.mark.integration
def test_invalid_endpoint(client):

    """Verify that an unknown route returns HTTP 404."""
    response = client.get("/invalid-endpoint")

    assert response.status_code == 404