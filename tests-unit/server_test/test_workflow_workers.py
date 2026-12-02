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
from app.workflow_workers import WorkflowWorkers, worker_key


@pytest.mark.skipif(os.name == "nt", reason="Worker sockets require Unix")
@pytest.mark.asyncio
async def test_workers_dispatch_to_the_authenticated_account(monkeypatch, tmp_path):
    with tempfile.TemporaryDirectory(prefix="comfy-workers-", dir="/tmp") as directory:
        root = Path(directory)
        received = []

        async def view(request):
            received.append((request.headers.get("Authorization"), request.headers.get("Cookie")))
            return web.Response(text="alice's input")

        async def prompt(request):
            payload = await request.json()
            received.append(payload["prompt_id"])
            return web.json_response({"prompt_id": payload["prompt_id"]})

        async def history(request):
            return web.json_response({request.match_info["id"]: {"status": {"status_str": "success"}}})

        app = web.Application()
        app.router.add_get("/view", view)
        app.router.add_post("/prompt", prompt)
        app.router.add_get("/history/{id}", history)
        runner = web.AppRunner(app)
        await runner.setup()
        alice = root / worker_key("alice")
        alice.mkdir()
        await web.UnixSite(runner, alice / "comfyui.sock").start()
        bob = root / worker_key("bob")
        bob.symlink_to(alice, target_is_directory=True)

        try:
            monkeypatch.setattr(server, "load_auth_config", lambda _: {"mode": "password", "worker_socket_directory": directory})
            monkeypatch.setattr(server.args, "auth_database", str(tmp_path / "auth.db"))
            monkeypatch.setattr(server.args, "front_end_root", str(tmp_path))
            monkeypatch.setattr(folder_paths, "user_directory", str(tmp_path / "user"))
            gateway = server.PromptServer(asyncio.get_running_loop(), MagicMock(enabled=False))
            gateway.app.add_routes(gateway.routes)
            for name in ("alice", "bob"):
                gateway.auth_manager.create_user(name, "correct horse battery staple")
            alice_headers = {"Authorization": "Bearer " + gateway.auth_manager.make_access_token("alice")}
            bob_headers = {"Authorization": "Bearer " + gateway.auth_manager.make_access_token("bob")}

            async with TestClient(TestServer(gateway.app)) as client:
                response = await client.get("/view", headers=alice_headers, params={"filename": "input.txt"})
                assert response.status == 200
                assert await response.text() == "alice's input"
                response = await client.get("/view", headers=bob_headers, params={"filename": "input.txt"})
                assert response.status == 503
                response = await client.post("/prompt", headers=bob_headers, json={"prompt": {"1": {}}})
                assert response.status == 503
                response = await client.post("/prompt", headers=alice_headers, json={"prompt": {"1": {}}})
                assert response.status == 200
                job_id = (await response.json())["prompt_id"]
                assert gateway.prompt_owners[job_id] == "alice"
                workers = WorkflowWorkers(root)
                result = await asyncio.to_thread(workers.execute, "alice", {"prompt_id": job_id, "prompt": {"1": {}}})
                assert result["status"]["status_str"] == "success"
                assert received == [(None, None), job_id]
        finally:
            await runner.cleanup()
