import asyncio
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import folder_paths
import server
from app.gateway_resources import add_worker_resource_routes
from app.workflow_workers import worker_key


def gateway_client(monkeypatch, tmp_path, **config):
    monkeypatch.setattr(folder_paths, "user_directory", str(tmp_path / "user"))
    monkeypatch.setattr(server.args, "auth_database", str(tmp_path / "auth.db"))
    monkeypatch.setattr(server.args, "front_end_root", str(tmp_path))
    gateway = server.PromptServer(asyncio.get_running_loop(), MagicMock(enabled=False),
                                  auth_config={"mode": "password", **config})
    gateway.auth_manager.add_routes(gateway.routes)
    gateway.user_manager.add_routes(gateway.routes)
    gateway.app.add_routes(gateway.routes)
    headers = {}
    for username in ("alice", "bob", "admin"):
        gateway.auth_manager.create_user(username, "correct horse battery staple", is_admin=username == "admin")
        headers[username] = {"Authorization": "Bearer " + gateway.auth_manager.issue_tokens(username)[0]}
    return TestClient(TestServer(gateway.app)), headers


@pytest.mark.asyncio
async def test_browser_can_follow_a_link_to_the_gateway(monkeypatch, tmp_path):
    client, headers = gateway_client(monkeypatch, tmp_path)
    (tmp_path / "index.html").write_text("<!doctype html><head></head><body>ComfyUI frontend</body>")
    navigation = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
    token = headers["alice"]["Authorization"].split()[1]

    async with client:
        response = await client.get("/", headers=navigation)
        assert response.url.path == "/auth/login.html"
        assert response.status == 200
        assert "Sign in to ComfyUI" in await response.text()
        assert (await client.get("/auth/login.html", headers={"Sec-Fetch-Site": "cross-site"})).status == 403
        assert (await client.post("/auth/login", headers=navigation, json={})).status == 403
        assert (await client.get("/queue", headers=navigation)).status == 401

        browser = {**navigation, "Cookie": f"comfyui_session={token}"}
        response = await client.get("/", headers=browser)
        assert response.status == 200
        html = await response.text()
        assert "ComfyUI frontend" in html
        assert '/auth/ui/workspace.js' in html
        assert (await client.get("/queue", headers=browser)).status == 403

        response = await client.get("/auth/account", headers=navigation)
        assert response.url.path == "/auth/login.html"
        response = await client.get("/auth/account", headers=browser)
        assert response.status == 200
        html = await response.text()
        assert "Change password" in html
        assert 'data-page="sharing"' not in html
        assert response.headers["X-Frame-Options"] == "SAMEORIGIN"
        response = await client.get("/auth/share", allow_redirects=False)
        assert response.status == 302
        response = await client.get("/auth/share", headers=headers["alice"])
        assert response.status == 200
        assert response.headers["X-Frame-Options"] == "SAMEORIGIN"
        assert 'id="grant-form"' in await response.text()
        assert (await client.get("/auth/ui/account.js")).status == 401
        assert (await client.get("/auth/ui/account.js", headers=browser)).status == 403
        assert (await client.get("/auth/ui/account.js", headers=headers["alice"])).status == 200


@pytest.mark.asyncio
async def test_existing_frontend_does_not_load_gateway_controls(monkeypatch, tmp_path):
    monkeypatch.setattr(folder_paths, "user_directory", str(tmp_path / "user"))
    monkeypatch.setattr(server.args, "auth_mode", "disabled")
    monkeypatch.setattr(server.args, "front_end_root", str(tmp_path))
    (tmp_path / "index.html").write_text("ComfyUI frontend")
    instance = server.PromptServer(asyncio.get_running_loop(), MagicMock(enabled=False), auth_config={})
    instance.app.add_routes(instance.routes)

    async with TestClient(TestServer(instance.app)) as client:
        response = await client.get("/")
        assert response.status == 200
        assert await response.text() == "ComfyUI frontend"
        assert (await client.get("/auth/account")).status == 404
        assert (await client.get("/auth/share")).status == 404
        assert (await client.get("/auth/jobs/no-job/files")).status == 404


@pytest.mark.asyncio
async def test_job_files_use_the_job_owner_and_exact_paths(monkeypatch, tmp_path):
    client, headers = gateway_client(monkeypatch, tmp_path)
    gateway = server.PromptServer.instance
    for owner in ("alice", "bob"):
        job_id = f"{owner}-job"
        gateway.prompt_owners[job_id] = owner
        gateway.prompt_queue.history[job_id] = {
            "prompt": (0, job_id, {}, {"create_time": 123}, []),
            "outputs": {
                "1": {"images": [
                    {"filename": "same.png", "type": "output", "subfolder": "first"},
                    {"filename": "same.png", "type": "output", "subfolder": "second"},
                    {"filename": "same.png", "type": "temp", "subfolder": ""},
                    {"filename": "../outside.png", "type": "output"},
                    {"filename": "outside.png", "type": "output", "subfolder": "/absolute"},
                ]},
                "2": {"text": ["only text"]},
            },
        }
    async with client:
        url = "/auth/jobs/alice-job/files"
        assert (await client.get(url)).status == 401
        assert (await client.get(url, headers=headers["bob"])).status == 404
        for viewer in ("alice", "admin"):
            response = await client.get(url, headers=headers[viewer])
            assert await response.json() == {
                "owner": "alice",
                "files": [
                    {"kind": "output", "path": "first/same.png"},
                    {"kind": "output", "path": "second/same.png"},
                    {"kind": "temp", "path": "same.png"},
                ],
            }
        response = await client.get("/auth/jobs/bob-job/files", headers=headers["admin"])
        assert (await response.json())["owner"] == "bob"
        response = await client.get("/api/jobs/alice-job", headers=headers["alice"])
        job = await response.json()
        assert job["preview_output"]["url"] == "/api/view?job_id=alice-job&type=output&filename=same.png&subfolder=first"
        assert job["outputs"]["1"]["images"][1]["url"].endswith("&subfolder=second")
        assert "url" not in job["outputs"]["1"]["images"][3]
        assert (await client.get("/view", params={"job_id": "alice-job"}, headers=headers["bob"])).status == 404


@pytest.mark.asyncio
async def test_workflow_permissions_include_revocable_public_and_named_grants(monkeypatch, tmp_path):
    client, headers = gateway_client(monkeypatch, tmp_path)
    url = "/auth/resources/alice/userdata/workflows/example.json"
    grant = {"owner": "alice", "resource": "userdata:workflows/example.json"}

    async with client:
        response = await client.post("/userdata/workflows%2Fexample.json", headers=headers["alice"], data=b'{"value":1}')
        assert response.status == 200
        assert (await client.get(url)).status == 401
        assert (await client.get(url, headers=headers["bob"])).status == 403
        assert (await client.get(url, headers=headers["admin"])).status == 200
        assert (await client.post("/auth/acl", json={**grant, "public_read": True}, headers=headers["bob"])).status == 403
        assert (await client.post("/auth/acl", json={**grant, "public_read": True}, headers=headers["alice"])).status == 204
        response = await client.get(url)
        assert response.status == 200
        assert response.headers["Content-Disposition"] == "attachment"
        assert await response.json(content_type=None) == {"value": 1}
        navigation = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
        assert (await client.get(url, headers=navigation)).status == 200
        assert (await client.get(url, headers={"Sec-Fetch-Site": "cross-site"})).status == 403
        assert (await client.put(url, data=b"new", headers=headers["bob"])).status == 403
        assert (await client.delete("/auth/acl", params=grant, headers=headers["alice"])).status == 204
        assert (await client.get(url, headers=navigation)).status == 401

        body = {**grant, "subject": "bob", "permission": "write"}
        assert (await client.post("/auth/acl", json=body, headers=headers["alice"])).status == 204
        assert (await client.put(url, data=b'{"value":2}', headers=headers["bob"])).status == 204
        assert (await client.get("/auth/resources/alice/userdata", headers=headers["bob"])).status == 403
        response = await client.get("/auth/resources/alice/userdata", headers=headers["admin"])
        assert await response.json() == {"files": ["workflows/example.json"]}
        response = await client.get("/userdata/workflows%2Fexample.json", headers=headers["alice"])
        assert await response.json(content_type=None) == {"value": 2}


@pytest.mark.skipif(os.name == "nt", reason="Worker sockets require Unix")
@pytest.mark.asyncio
async def test_worker_files_can_be_shared_through_the_gateway(monkeypatch, tmp_path):
    output = tmp_path / "output"
    output.mkdir()
    (output / "private.txt").write_text("worker file")
    (output / "alias.txt").symlink_to(output / "private.txt")
    monkeypatch.setattr(folder_paths, "output_directory", str(output))
    with tempfile.TemporaryDirectory(prefix="comfy-files-", dir="/tmp") as directory:
        routes = web.RouteTableDef()
        add_worker_resource_routes(routes)
        app = web.Application()
        app.add_routes(routes)
        runner = web.AppRunner(app)
        await runner.setup()
        socket_dir = Path(directory) / worker_key("alice")
        socket_dir.mkdir()
        await web.UnixSite(runner, socket_dir / "comfyui.sock").start()
        try:
            client, headers = gateway_client(monkeypatch, tmp_path, worker_socket_directory=directory)
            url = "/auth/resources/alice/output/private.txt"
            async with client:
                assert (await client.get(url, headers=headers["bob"])).status == 403
                assert (await client.get(url, headers=headers["admin"])).status == 200
                grant = {"resource": "output:private.txt", "subject": "bob", "permission": "write"}
                assert (await client.post("/auth/acl", json=grant, headers=headers["alice"])).status == 204
                assert (await client.put(url, data=b"updated", headers=headers["bob"])).status == 204
                assert (output / "private.txt").read_bytes() == b"updated"
                assert (await client.get("/auth/resources/alice/output/alias.txt", headers=headers["alice"])).status == 403
                assert (await client.delete(url, headers=headers["admin"])).status == 204
                assert not (output / "private.txt").exists()
        finally:
            await runner.cleanup()
