"""Dispatch authenticated jobs to operator-provisioned ComfyUI workers."""

import asyncio
import hashlib
import json
import logging
import stat
import threading
import uuid
from contextlib import AsyncExitStack
from pathlib import Path

import aiohttp

from protocol import BinaryEventTypes


def worker_key(username):
    return hashlib.sha256(username.encode("utf-8")).hexdigest()[:24]


class WorkflowWorkers:
    def __init__(self, socket_directory, *, job_timeout=3600):
        self.socket_directory = Path(socket_directory).resolve(strict=True)
        if not self.socket_directory.is_dir():
            raise ValueError("Worker socket directory must be a directory")
        self.job_timeout = job_timeout
        self._lock = threading.Lock()
        self._prompt_id = None
        self._cancel_requested = False

    def socket_path(self, username):
        path = self.socket_directory / worker_key(username) / "comfyui.sock"
        try:
            if path.parent.resolve() != path.parent or not stat.S_ISSOCK(path.lstat().st_mode):
                return None
        except FileNotFoundError:
            return None
        return path

    def client(self, username):
        path = self.socket_path(username)
        if path is None:
            raise ConnectionError("No isolated workflow worker is available for this account")
        return aiohttp.ClientSession(
            "http://worker", connector=aiohttp.UnixConnector(path=str(path)),
            timeout=aiohttp.ClientTimeout(total=15),
        )

    def cancel(self, prompt_id):
        with self._lock:
            if self._prompt_id != prompt_id:
                return False
            self._cancel_requested = True
            return True

    def execute(self, username, payload, event_sink=None):
        prompt_id = payload["prompt_id"]
        with self._lock:
            self._prompt_id = prompt_id
            self._cancel_requested = False
        try:
            return asyncio.run(self._execute(username, payload, event_sink))
        finally:
            with self._lock:
                self._prompt_id = None
                self._cancel_requested = False

    @staticmethod
    async def _forward_events(socket, prompt_id, sink):
        async for message in socket:
            if message.type == aiohttp.WSMsgType.TEXT:
                try:
                    envelope = json.loads(message.data)
                except ValueError:
                    continue
                if not isinstance(envelope, dict):
                    continue
                event, data = envelope.get("type"), envelope.get("data")
                if (event in ("executing", "executed", "progress", "progress_state", "execution_cached")
                        and isinstance(data, dict) and data.get("prompt_id") == prompt_id
                        and (event != "executing" or data.get("node") is not None)):
                    sink(event, data)
            elif message.type == aiohttp.WSMsgType.BINARY and len(message.data) > 4:
                event = int.from_bytes(message.data[:4], "big")
                if event in (BinaryEventTypes.PREVIEW_IMAGE, BinaryEventTypes.PREVIEW_IMAGE_WITH_METADATA, BinaryEventTypes.TEXT):
                    sink(event, message.data[4:])

    async def _execute(self, username, payload, event_sink):
        prompt_id = payload["prompt_id"]
        async with self.client(username) as client, AsyncExitStack() as stack:
            if event_sink is not None:
                client_id = uuid.uuid4().hex
                try:
                    socket = await stack.enter_async_context(client.ws_connect("/ws", params={"clientId": client_id}))
                except (aiohttp.ClientError, TimeoutError):
                    logging.warning("Workflow worker live events are unavailable")
                else:
                    payload = {**payload, "client_id": client_id}
                    relay = asyncio.create_task(self._forward_events(socket, prompt_id, event_sink))

                    async def close_relay():
                        relay.cancel()
                        await asyncio.gather(relay, return_exceptions=True)

                    stack.push_async_callback(close_relay)
            try:
                async with client.post("/prompt", json=payload, allow_redirects=False) as response:
                    if response.status == 400:
                        rejection = await response.json()
                        return {"error": rejection.get("error"), "node_errors": rejection.get("node_errors", {})}
                    if response.status != 200 or (await response.json()).get("prompt_id") != prompt_id:
                        logging.warning("Workflow worker did not acknowledge the job. Waiting for a terminal record.")
            except aiohttp.ClientConnectorError:
                raise  # No connection was made and no job reached this worker.
            except (aiohttp.ClientError, TimeoutError, ValueError):
                logging.warning("Workflow submission was interrupted. Waiting for a terminal record.")

            # A job remains in the shared queue's running slot until the worker
            # acknowledges completion, including after a cancellation request.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.job_timeout
            next_interrupt = 0
            while True:
                with self._lock:
                    should_cancel = self._cancel_requested
                try:
                    async with client.get(f"/history/{prompt_id}", allow_redirects=False) as response:
                        response.raise_for_status()
                        history = (await response.json()).get(prompt_id)
                    if isinstance(history, dict) and isinstance(history.get("status"), dict):
                        return history
                    now = loop.time()
                    if now >= next_interrupt and (should_cancel or now >= deadline):
                        async with client.post("/interrupt", json={"prompt_id": prompt_id}, allow_redirects=False) as response:
                            response.raise_for_status()
                        next_interrupt = now + 1
                except (aiohttp.ClientError, TimeoutError, ValueError):
                    # We cannot assume a submitted job stopped on disconnect.
                    logging.warning("Lost contact with an active workflow worker. Holding the queue slot.")
                    await asyncio.sleep(5)
                    continue
                await asyncio.sleep(0.25)


def run_worker_queue(queue, server, workers):
    while True:
        queue_item = queue.get()
        if queue_item is None:
            continue
        item, item_id = queue_item
        _, prompt_id, prompt, extra_data, targets, sensitive = item
        owner = server.prompt_owners[prompt_id]
        client_id = sensitive.get("client_id")
        event_sink = None
        if client_id is not None:
            def event_sink(event, data, sid=client_id):
                server.send_sync(event, data, sid)
            server.send_sync("execution_start", {"prompt_id": prompt_id}, client_id)
        payload = {
            "prompt_id": prompt_id, "prompt": prompt,
            "extra_data": {**extra_data, **sensitive, "client_id": None},
            "partial_execution_targets": targets,
        }
        try:
            result = workers.execute(owner, payload, event_sink)
        except (aiohttp.ClientError, ConnectionError, TimeoutError, ValueError):
            logging.exception("Isolated workflow dispatch failed")
            result = {"error": "Isolated workflow worker is unavailable"}
        status = result.get("status", {})
        success = status.get("status_str") == "success"
        messages = status.get("messages", [])
        if "error" in result:
            messages = [("execution_error", {
                "prompt_id": prompt_id, "exception_message": str(result["error"]),
                "node_errors": result.get("node_errors", {}),
            })]
        queue.task_done(
            item_id, {"outputs": result.get("outputs", {}), "meta": result.get("meta", {})},
            status=queue.ExecutionStatus("success" if success else "error", success, messages),
            process_item=lambda prompt_item: prompt_item[:5],
        )
        if client_id is not None:
            for event, data in messages:
                if event in ("execution_error", "execution_interrupted", "execution_success"):
                    server.send_sync(event, data, client_id)
            server.send_sync("executing", {"node": None, "prompt_id": prompt_id}, client_id)
