import os
from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict

from app.main import app

pytestmark = [pytest.mark.integration, pytest.mark.security]
PRODUCTS = "/api/v1/products"
CATEGORIES = "/api/v1/categories"


@pytest.fixture
async def public_catalog() -> AsyncIterator[tuple[httpx.AsyncClient, str, str, dict[str, UUID]]]:
    """Seed disposable rows and use the actual restricted FastAPI runtime pool."""
    dsn = os.environ.get("VOXFLOW_TEST_ADMIN_DATABASE_URL")
    if not dsn:
        pytest.skip("VOXFLOW_TEST_ADMIN_DATABASE_URL is required for public catalog fixtures")
    destination = conninfo_to_dict(dsn)
    assert (destination.get("host"), destination.get("port"), destination.get("dbname")) == (
        "127.0.0.1", "56322", "postgres",
    )
    active, unrelated, disabled = uuid4(), uuid4(), uuid4()
    active_slug = f"catalog-{active}"
    disabled_slug = f"catalog-{disabled}"
    ids = {
        name: uuid4()
        for name in ("accessories", "cases", "hidden_category", "other_category", "cable", "case", "charger",
                     "hidden_product", "other_product", "disabled_product")
    }

    async with (
        await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin,
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.test") as client,
    ):
        assert app.state.database_pool is not None
        try:
            for tenant_id in (active, unrelated, disabled):
                await admin.execute(
                    "INSERT INTO public.tenants (id, name, slug, is_active) VALUES (%s, 'Fixture store', %s, %s)",
                    (tenant_id, f"catalog-{tenant_id}", tenant_id != disabled),
                )
            categories = [
                ("accessories", active, True), ("cases", active, True),
                ("hidden_category", active, False), ("other_category", unrelated, True),
            ]
            for name, tenant_id, is_active in categories:
                await admin.execute(
                    """
                    INSERT INTO public.categories (id, tenant_id, name, slug, is_active)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (ids[name], tenant_id, name, name.replace("_", "-"), is_active),
                )
            products = [
                ("cable", active, "accessories", "Fixture cable 100%", 8, True),
                ("case", active, "cases", "Fixture case", 0, True),
                ("charger", active, "hidden_category", "Fixture charger", 3, True),
                ("hidden_product", active, "accessories", "Hidden cable", 3, False),
                ("other_product", unrelated, "other_category", "Unrelated cable", 1, True),
                ("disabled_product", disabled, None, "Disabled store cable", 1, True),
            ]
            for name, tenant_id, category, label, quantity, is_active in products:
                await admin.execute(
                    """
                    INSERT INTO public.products
                        (id, tenant_id, category_id, name, slug, sku, price, stock_quantity, is_active)
                    VALUES (%s, %s, %s, %s, %s, 'INTERNAL-' || %s, 19.95, %s, %s)
                    """,
                    (ids[name], tenant_id, ids.get(category), label, name.replace("_", "-"), name, quantity,
                     is_active),
                )
            yield client, active_slug, disabled_slug, ids
        finally:
            for table in ("products", "categories", "tenants"):
                tenant_column = "id" if table == "tenants" else "tenant_id"
                await admin.execute(
                    f"DELETE FROM public.{table} WHERE {tenant_column} = ANY(%s)",
                    ([active, unrelated, disabled],),
                )


async def test_public_categories_page_and_scope(public_catalog):
    """Return active categories with only public fields and a stable continuation."""
    client, active_slug, _, ids = public_catalog
    expected = sorted(str(ids[key]) for key in ("accessories", "cases"))
    params = {"store_slug": active_slug, "limit": 1}
    first = await client.get(CATEGORIES, params=params)
    assert first.status_code == 200, first.text
    assert first.headers["Cache-Control"] == "no-store"
    assert first.json()["items"][0]["id"] == expected[0]
    assert set(first.json()["items"][0]) == {"id", "name", "description"}
    assert first.json()["next_cursor"] == expected[0]
    second = await client.get(CATEGORIES, params={**params, "cursor": first.json()["next_cursor"]})
    assert second.status_code == 200, second.text
    assert [row["id"] for row in second.json()["items"]] == expected[1:]
    assert second.json()["next_cursor"] is None


async def test_public_products_page_filters_and_availability(public_catalog):
    """Keep search literal and scope filters and availability to the active store."""
    client, active_slug, _, ids = public_catalog
    params = {"store_slug": active_slug}
    expected = sorted(str(ids[key]) for key in ("cable", "case", "charger"))
    first = await client.get(PRODUCTS, params={**params, "limit": 1})
    assert first.status_code == 200, first.text
    assert first.headers["Cache-Control"] == "no-store"
    assert first.json()["items"][0]["id"] == first.json()["next_cursor"] == expected[0]
    remaining = await client.get(PRODUCTS, params={**params, "cursor": expected[0]})
    assert remaining.status_code == 200, remaining.text
    assert [row["id"] for row in remaining.json()["items"]] == expected[1:]
    assert remaining.json()["next_cursor"] is None

    for search in ("  CABLE ", "%"):
        result = await client.get(PRODUCTS, params={**params, "q": search})
        assert result.status_code == 200, result.text
        assert result.json()["items"] == [
            {
                "id": str(ids["cable"]), "category_id": str(ids["accessories"]), "name": "Fixture cable 100%",
                "description": None, "unit_price": "19.95", "currency": "INR", "is_available": True,
            },
        ]

    result = await client.get(PRODUCTS, params={**params, "category_id": str(ids["cases"])})
    assert result.status_code == 200, result.text
    assert len(result.json()["items"]) == 1
    assert result.json()["items"][0]["id"] == str(ids["case"])
    assert result.json()["items"][0]["is_available"] is False
    for name in ("hidden_category", "other_category"):
        result = await client.get(PRODUCTS, params={**params, "category_id": str(ids[name])})
        assert result.status_code == 200, result.text
        assert result.json() == {"items": [], "next_cursor": None}


async def test_public_product_detail_hides_unavailable_scope(public_catalog):
    """Share one not-found result for hidden, foreign and missing product selectors."""
    client, active_slug, disabled_slug, ids = public_catalog
    visible = await client.get(f"{PRODUCTS}/{ids['charger']}", params={"store_slug": active_slug})
    assert visible.status_code == 200, visible.text
    assert visible.headers["Cache-Control"] == "no-store"
    assert visible.json()["category_id"] is None
    for slug, product_id in (
        (active_slug, ids["hidden_product"]), (active_slug, ids["other_product"]),
        (disabled_slug, ids["disabled_product"]), (active_slug, uuid4()),
    ):
        response = await client.get(f"{PRODUCTS}/{product_id}", params={"store_slug": slug})
        assert response.status_code == 404, response.text
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json()["code"] == "NOT_FOUND"


async def test_public_catalog_rejects_unavailable_stores_and_invalid_requests(public_catalog):
    """Use private errors and reject credentials instead of silently downgrading."""
    client, active_slug, disabled_slug, _ = public_catalog
    for endpoint in (PRODUCTS, CATEGORIES):
        for slug in (disabled_slug, f"catalog-{uuid4()}"):
            response = await client.get(endpoint, params={"store_slug": slug})
            assert response.status_code == 404, response.text
            assert response.headers["Cache-Control"] == "no-store"
        response = await client.get(endpoint, params={"store_slug": active_slug, "limit": 101})
        assert response.status_code == 422
        assert response.headers["Cache-Control"] == "no-store"
        response = await client.get(
            endpoint, params={"store_slug": active_slug}, headers={"Authorization": "Bearer synthetic"},
        )
        assert response.status_code == 400
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json()["code"] == "UNSUPPORTED_AUTHORIZATION"
