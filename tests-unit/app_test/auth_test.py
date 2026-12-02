import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.auth import AUTH_USER_KEY, AuthManager, create_auth_middleware
from app.user_manager import UserManager


@pytest.fixture
def auth_manager(tmp_path):
    manager = AuthManager(str(tmp_path / "auth.db"))
    manager.create_user("alice", "correct horse battery staple")
    manager.create_user("admin", "correct horse battery staple admin", is_admin=True)
    return manager


@pytest.mark.asyncio
async def test_password_authentication_and_token_revocation(auth_manager):
    assert auth_manager.authenticate("alice", "wrong") is None
    assert auth_manager.authenticate("alice", "correct horse battery staple")["username"] == "alice"

    access, refresh = auth_manager.issue_tokens("alice")
    assert auth_manager.resolve_access_token(access)["username"] == "alice"
    rotated_access, rotated_refresh = auth_manager.refresh(refresh)
    assert auth_manager.resolve_access_token(access) is None
    assert auth_manager.refresh(refresh) is None
    assert auth_manager.resolve_access_token(rotated_access)["username"] == "alice"
    auth_manager.revoke_session(rotated_access)
    assert auth_manager.resolve_access_token(rotated_access) is None
    assert auth_manager.refresh(rotated_refresh) is None


def test_expiry_and_password_reset_revoke_credentials(auth_manager):
    expired, refresh = auth_manager.issue_tokens("alice", access_lifetime=0)
    assert auth_manager.resolve_access_token(expired) is None
    access, refresh = auth_manager.refresh(refresh)
    auth_manager.reset_password("alice", "updated fixture password")
    assert auth_manager.resolve_access_token(access) is None
    assert auth_manager.refresh(refresh) is None
    assert auth_manager.authenticate("alice", "correct horse battery staple") is None
    assert auth_manager.authenticate("alice", "updated fixture password") is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("anonymous_health,status", [(False, 401), (True, 200)])
async def test_health_is_anonymous_only_when_configured(auth_manager, anonymous_health, status):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager, anonymous_health=anonymous_health)])
    routes = web.RouteTableDef()
    auth_manager.add_routes(routes)
    app.add_routes(routes)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get("/health")).status == status


@pytest.mark.asyncio
async def test_logout_and_disable_revoke_access_and_refresh(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])
    routes = web.RouteTableDef()
    auth_manager.add_routes(routes)
    app.add_routes(routes)
    admin = {"Authorization": "Bearer " + auth_manager.issue_tokens("admin")[0]}
    access, refresh = auth_manager.issue_tokens("alice")
    alice = {"Authorization": f"Bearer {access}"}
    async with TestClient(TestServer(app)) as client:
        assert (await client.post("/auth/logout", headers=alice)).status == 200
        assert (await client.get("/auth/me", headers=alice)).status == 401
        assert auth_manager.refresh(refresh) is None
        access, refresh = auth_manager.issue_tokens("alice")
        assert (await client.post("/auth/users/alice/disable", headers=admin)).status == 204
        assert auth_manager.resolve_access_token(access) is None
        assert auth_manager.refresh(refresh) is None


@pytest.mark.asyncio
async def test_missing_credentials_return_401(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])

    async def protected(request):
        return web.json_response({"ok": True})

    app.router.add_get("/protected", protected)
    async with TestClient(TestServer(app)) as client:
        response = await client.get("/protected")
        assert response.status == 401
        assert (await response.json())["error"] == "Authentication required"


@pytest.mark.asyncio
async def test_valid_bearer_identity_reaches_handler(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])
    access, _ = auth_manager.issue_tokens("alice")

    async def protected(request):
        return web.json_response(request[AUTH_USER_KEY])

    app.router.add_get("/protected", protected)
    async with TestClient(TestServer(app)) as client:
        response = await client.get("/protected", headers={"Authorization": f"Bearer {access}"})
        assert response.status == 200
        assert (await response.json())["username"] == "alice"


@pytest.mark.asyncio
async def test_websocket_without_credentials_is_rejected(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])

    async def websocket(request):
        return web.WebSocketResponse()

    app.router.add_get("/ws", websocket)
    async with TestClient(TestServer(app)) as client:
        response = await client.get("/ws")
        assert response.status == 401


@pytest.mark.asyncio
async def test_cookie_mutation_requires_the_browser_origin(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])
    routes = web.RouteTableDef()
    auth_manager.add_routes(routes)
    app.add_routes(routes)

    async def protected(request):
        return web.json_response({"ok": True})

    app.router.add_post("/protected", protected)
    async with TestClient(TestServer(app)) as client:
        login = await client.post("/auth/login", json={
            "username": "alice",
            "password": "correct horse battery staple",
        })
        assert login.status == 200
        session_cookie = login.cookies["comfyui_session"].value
        assert login.cookies["comfyui_session"]["secure"]
        headers = {"Cookie": f"comfyui_session={session_cookie}"}
        origin = str(client.make_url("/").origin())
        response = await client.post("/protected", headers={**headers, "Origin": origin})
        assert response.status == 200
        response = await client.post("/protected", headers={**headers, "Origin": "https://other.example"})
        assert response.status == 403
        response = await client.post("/protected", headers=headers)
        assert response.status == 403
        response = await client.post("/protected", headers={**headers, "Authorization": "Bearer invalid"})
        assert response.status == 401


@pytest.mark.asyncio
async def test_only_administrators_can_create_users(auth_manager):
    app = web.Application(middlewares=[create_auth_middleware(auth_manager)])
    routes = web.RouteTableDef()
    auth_manager.add_routes(routes)
    app.add_routes(routes)
    async with TestClient(TestServer(app)) as client:
        login = await client.post("/auth/login", json={
            "username": "alice",
            "password": "correct horse battery staple",
        })
        access = (await login.json())["access_token"]
        response = await client.post(
            "/auth/users",
            json={"username": "bob", "password": "correct horse battery staple"},
            headers={"Authorization": f"Bearer {access}"},
        )
        assert response.status == 403


def test_auth_database_is_centralized_and_bootstrap(monkeypatch, tmp_path):
    monkeypatch.setenv("COMFYUI_AUTH_BOOTSTRAP_USERNAME", "admin")
    monkeypatch.setenv("COMFYUI_AUTH_BOOTSTRAP_PASSWORD", "correct horse battery staple")
    manager = AuthManager(str(tmp_path / "data" / "comfyui-auth.db"))
    assert manager.authenticate("admin", "correct horse battery staple")["is_admin"] is True


def test_username_validation(auth_manager):
    with pytest.raises(ValueError):
        auth_manager.create_user("../escape", "correct horse battery staple")


def test_authenticated_identity_maps_to_profile():
    manager = object.__new__(UserManager)
    request = {AUTH_USER_KEY: {"username": "alice"}}
    assert manager.get_request_user_id(request) == "alice"


def test_authenticated_identity_cannot_escape_profile_directory():
    manager = object.__new__(UserManager)
    request = {AUTH_USER_KEY: {"username": "../alice"}}
    with pytest.raises(KeyError):
        manager.get_request_user_id(request)


def test_resource_acl_allows_public_read_only(auth_manager):
    resource = "userdata:workflows/example.json"
    auth_manager.grant_access(resource, "alice", None, "read", public_read=True)
    assert auth_manager.has_grant(resource, "alice", None, "read")
    assert not auth_manager.has_grant(resource, "alice", None, "write")
    assert not auth_manager.has_grant(resource, "admin", None, "read")
    assert auth_manager.list_access(resource, "alice")[0]["public_read"] == 1
    with pytest.raises(ValueError):
        auth_manager.grant_access(resource, "alice", None, "write", public_read=True)


@pytest.mark.asyncio
async def test_disabled_gateway_preserves_existing_requests():
    manager = AuthManager(None)
    app = web.Application(middlewares=[create_auth_middleware(manager)])

    async def legacy_route(request):
        return web.json_response({"ok": True})

    app.router.add_get("/legacy", legacy_route)
    async with TestClient(TestServer(app)) as client:
        response = await client.get("/legacy")
        assert response.status == 200


def test_legacy_deletion_is_explicit_and_one_time(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "default").mkdir()
    (data_dir / "default" / "workflow.json").write_text("{}")
    (data_dir / "old-profile").mkdir()
    (data_dir / "users.json").write_text('{"old-profile": "Old profile"}')
    (data_dir / "comfyui.db").write_bytes(b"application database")
    (data_dir / "__system").mkdir()
    manager = AuthManager(str(data_dir / "comfyui-auth.db"))
    manager.delete_legacy_data(str(data_dir))
    assert not (data_dir / "default").exists()
    assert not (data_dir / "old-profile").exists()
    assert not (data_dir / "users.json").exists()
    assert (data_dir / "comfyui.db").read_bytes() == b"application database"
    assert (data_dir / "__system").is_dir()
    (data_dir / "alice").mkdir()
    manager.delete_legacy_data(str(data_dir))
    assert (data_dir / "alice").exists()
