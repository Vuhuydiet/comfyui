import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.auth import AUTH_USER_KEY, AuthManager, create_auth_middleware
from app.user_manager import UserManager


@pytest.fixture
def auth_manager(tmp_path):
    manager = AuthManager(str(tmp_path / "auth.db"), str(tmp_path / "user"))
    manager.create_user("alice", "correct horse battery staple")
    manager.create_user("admin", "correct horse battery staple admin", is_admin=True)
    return manager


@pytest.mark.asyncio
async def test_password_authentication_and_token_revocation(auth_manager):
    assert auth_manager.authenticate("alice", "wrong") is None
    assert auth_manager.authenticate("alice", "correct horse battery staple")["username"] == "alice"

    access, refresh = auth_manager.issue_tokens("alice")
    assert auth_manager.resolve_access_token(auth_manager.make_access_token("alice"))["username"] == "alice"
    assert auth_manager.refresh(refresh) is not None
    auth_manager.revoke_refresh(refresh)
    assert auth_manager.refresh(refresh) is None
    assert access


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
    access = auth_manager.make_access_token("alice")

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
    manager = AuthManager(str(tmp_path / "data" / "comfyui-auth.db"), str(tmp_path / "data"))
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
    auth_manager.register_resource("file:/tmp/workflow.json", "alice")
    auth_manager.grant_access("workflow-1", "alice", None, "read", public_read=True)
    auth_manager.grant_access("file:/tmp/workflow.json", "alice", None, "read", public_read=True)
    assert auth_manager.can_access("file:/tmp/workflow.json", None, "read")
    assert auth_manager.list_access("workflow-1", "alice")[0]["public_read"] == 1
    with pytest.raises(ValueError):
        auth_manager.grant_access("workflow-1", "alice", None, "write", public_read=True)


@pytest.mark.asyncio
async def test_disabled_gateway_preserves_existing_requests():
    manager = AuthManager(None, "/tmp/comfyui-auth-test")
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
    manager = AuthManager(str(data_dir / "comfyui-auth.db"), str(data_dir))
    manager.delete_legacy_data(str(data_dir))
    assert not (data_dir / "default").exists()
    assert not (data_dir / "old-profile").exists()
    assert not (data_dir / "users.json").exists()
    assert (data_dir / "comfyui.db").read_bytes() == b"application database"
    assert (data_dir / "__system").is_dir()
    (data_dir / "alice").mkdir()
    manager.delete_legacy_data(str(data_dir))
    assert (data_dir / "alice").exists()
