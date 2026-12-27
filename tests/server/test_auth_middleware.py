"""Tests for API key authentication middleware."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi", reason="openjarvis[server] not installed")

from fastapi import FastAPI
from fastapi.testclient import TestClient

from ultron.server.auth_middleware import AuthMiddleware


def _make_app(api_key: str) -> FastAPI:
    app = FastAPI()
    app.add_middleware(AuthMiddleware, api_key=api_key)

    @app.get("/v1/models")
    async def models():
        return {"models": []}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/webhooks/twilio")
    async def twilio_webhook():
        return {"status": "received"}

    @app.get("/metrics")
    async def metrics():
        return {"requests": 0}

    return app


@pytest.fixture
def client():
    return TestClient(_make_app("oj_sk_test123"))


class TestAuthMiddleware:
    def test_rejects_missing_auth_header(self, client):
        resp = client.get("/v1/models")
        assert resp.status_code == 401
        assert "missing" in resp.json()["detail"].lower()

    def test_rejects_wrong_key(self, client):
        resp = client.get(
            "/v1/models",
            headers={"Authorization": "Bearer wrong"},
        )
        assert resp.status_code == 401
        assert "invalid" in resp.json()["detail"].lower()

    def test_accepts_valid_key(self, client):
        resp = client.get(
            "/v1/models",
            headers={"Authorization": "Bearer oj_sk_test123"},
        )
        assert resp.status_code == 200

    def test_health_exempt(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200

    def test_webhooks_exempt(self, client):
        resp = client.post("/webhooks/twilio")
        assert resp.status_code == 200

    def test_metrics_requires_auth(self, client):
        resp = client.get("/metrics")
        assert resp.status_code == 401

    def test_metrics_accepts_valid_key(self, client):
        resp = client.get("/metrics", headers={"Authorization": "Bearer oj_sk_test123"})
        assert resp.status_code == 200

    def test_no_key_configured_allows_all(self):
        client = TestClient(_make_app(""))
        resp = client.get("/v1/models")
        assert resp.status_code == 200
        assert client.get("/metrics").status_code == 200

    def test_cors_preflight_exempt(self, client):
        """Regression for #758: browser preflights never carry Authorization,
        so AuthMiddleware must not reject OPTIONS with 401 -- otherwise the
        request never reaches CORSMiddleware and preflight fails outright."""
        resp = client.options(
            "/v1/models",
            headers={
                "Origin": "https://example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert resp.status_code != 401

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"Origin": "https://example.com"},
            {"Access-Control-Request-Method": "GET"},
        ],
    )
    def test_non_preflight_options_still_requires_auth(self, client, headers):
        resp = client.options("/v1/models", headers=headers)
        assert resp.status_code == 401


class TestApiDocsAreGated:
    """The OpenAPI schema and its viewers must not be readable unauthenticated.

    On an exposed deployment they hand an attacker a complete map of every
    route and payload shape, which is useful reconnaissance even though the
    endpoints themselves are protected.
    """

    @pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
    def test_docs_require_auth(self, path):
        app = _make_app("oj_sk_test123")
        with TestClient(app) as c:
            assert c.get(path).status_code == 401

    @pytest.mark.parametrize("path", ["/openapi.json", "/docs"])
    def test_docs_reachable_with_key(self, path):
        app = _make_app("oj_sk_test123")
        with TestClient(app) as c:
            r = c.get(path, headers={"Authorization": "Bearer oj_sk_test123"})
            assert r.status_code == 200

    @pytest.mark.parametrize("path", ["/openapi.json", "/docs"])
    def test_docs_open_when_no_key_configured(self, path):
        """Keyless local use is unchanged — the middleware no-ops without a key."""
        app = _make_app("")
        with TestClient(app) as c:
            assert c.get(path).status_code == 200

    def test_health_stays_open(self):
        app = _make_app("oj_sk_test123")
        with TestClient(app) as c:
            assert c.get("/health").status_code == 200


class TestPersistentBrowserPairing:
    @pytest.fixture
    def paired_app(self, monkeypatch):
        monkeypatch.setenv("OPENJARVIS_CLOUD_PUBLIC", "1")
        monkeypatch.setenv("ULTRON_ALLOWED_ORIGINS", "https://ultron.example")
        app = _make_app("test-owner-key")
        @app.post("/api/action")
        async def action():
            return {"ok": True}
        return app

    def test_pair_once_then_stays_authenticated_after_restart(self, paired_app, monkeypatch):
        from ultron.server.auth_middleware import _SESSION_COOKIE

        c = TestClient(paired_app, base_url="https://ultron.example")
        assert c.get("/v1/models").status_code == 401
        assert c.get("/api/pair").status_code == 200
        assert c.post("/api/pair/create").status_code == 401
        issue = c.post("/api/pair/create", headers={"Authorization": "Bearer test-owner-key"})
        assert issue.status_code == 200
        token = issue.json()["token"]
        assert c.post("/api/pair/redeem", json={"token": token},
                      headers={"Origin": "https://foreign.example"}).status_code == 403
        redeem = c.post("/api/pair/redeem", json={"token": token},
                        headers={"Origin": "https://ultron.example"})
        assert redeem.status_code == 200
        attrs = redeem.headers["set-cookie"].lower()
        assert all(s in attrs for s in ["httponly", "secure", "samesite=strict", "path=/", "max-age="])
        assert "test-owner-key" not in attrs
        assert c.get("/v1/models").status_code == 200
        assert c.post("/api/pair/redeem", json={"token": token},
                      headers={"Origin": "https://ultron.example"}).status_code == 401
        assert c.post("/api/action", headers={"Origin": "https://ultron.example"}).status_code == 200
        assert c.post("/api/action", headers={"Origin": "https://foreign.example"}).status_code == 401
        assert c.post("/api/action").status_code == 401
        assert c.get("/v1/models", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 401
        assert c.post("/api/pair/create").status_code == 401  # no further pairing via cookie
        session = c.cookies.get(_SESSION_COOKIE)
        other = TestClient(_make_app("test-owner-key"), base_url="https://ultron.example")
        other.cookies.set(_SESSION_COOKIE, session)
        assert other.get("/v1/models").status_code == 200
        rotated = TestClient(_make_app("new-owner-key"), base_url="https://ultron.example")
        rotated.cookies.set(_SESSION_COOKIE, session)
        assert rotated.get("/v1/models").status_code == 401
        exit_response = c.post("/api/pair/logout", headers={"Origin": "https://ultron.example"})
        assert exit_response.status_code == 200
        assert c.get("/v1/models").status_code == 401

    def test_pairing_disabled_without_configured_https_origin(self, monkeypatch):
        monkeypatch.setenv("OPENJARVIS_CLOUD_PUBLIC", "1")
        monkeypatch.setenv("ULTRON_ALLOWED_ORIGINS", "https://ultron.example")
        c = TestClient(_make_app("test-owner-key"), base_url="https://wrong.example")
        assert c.get("/api/pair").status_code == 404
        assert c.post("/api/pair/create", headers={"Authorization": "Bearer test-owner-key"}).status_code == 404

    def test_cookie_tampering_and_expiry(self, monkeypatch):
        from ultron.server.auth_middleware import _new_session, _session_valid
        token = _new_session("test-owner-key")
        assert _session_valid(token, "test-owner-key")
        replacement = "0" if token[-1] != "0" else "1"
        assert not _session_valid(token[:-1] + replacement, "test-owner-key")
        assert not _session_valid(token, "different-key")
        monkeypatch.setattr("ultron.server.auth_middleware.time.time", lambda: 10**12)
        assert not _session_valid(token, "test-owner-key")
