import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    """Start the real FastAPI lifespan for a synchronous test client."""
    with TestClient(app) as test_client:
        yield test_client