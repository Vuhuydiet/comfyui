import asyncio
from unittest.mock import MagicMock

import pytest
from aiohttp.test_utils import TestClient, TestServer

import folder_paths
import server


@pytest.mark.asyncio
async def test_client_ids_are_scoped_to_the_authenticated_account(monkeypatch, tmp_path):
    monkeypatch.setattr(server.args, "auth_mode", "password")
    monkeypatch.setattr(server.args, "auth_database", str(tmp_path / "auth.db"))
    monkeypatch.setattr(server.args, "front_end_root", str(tmp_path))
    monkeypatch.setattr(folder_paths, "user_directory", str(tmp_path / "user"))
    instance = server.PromptServer(asyncio.get_running_loop(), MagicMock(enabled=False))
    instance.app.add_routes(instance.routes)
    for username in ("alice", "bob"):
        instance.auth_manager.create_user(username, "correct horse battery staple")

    async with TestClient(TestServer(instance.app)) as client:
        async with (
            client.ws_connect("/ws?clientId=common", headers={
                "Authorization": "Bearer " + instance.auth_manager.make_access_token("alice"),
            }) as alice,
            client.ws_connect("/ws?clientId=common", headers={
                "Authorization": "Bearer " + instance.auth_manager.make_access_token("bob"),
            }) as bob,
        ):
            for socket in (alice, bob):
                status = await socket.receive_json(timeout=2)
                assert status["data"]["sid"] == "common"
            await alice.send_json({"type": "feature_flags", "data": {}})
            assert (await alice.receive_json(timeout=2))["type"] == "feature_flags"
