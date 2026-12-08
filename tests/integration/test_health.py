import pytest


@pytest.mark.integration
def test_health_endpoint(client):

    response = client.get("/health")

    assert response.status_code == 200


@pytest.mark.integration
def test_invalid_endpoint(client):

    response = client.get("/invalid-endpoint")

    assert response.status_code == 404