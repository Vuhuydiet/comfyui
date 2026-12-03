"""CPU smoke test using a disposable gateway and two Linux worker containers."""

import hashlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path):
        super().__init__("localhost", timeout=10)
        self.socket_path = str(socket_path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def call(address, method, path, *, body=None, token=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    client = UnixHTTPConnection(address)
    try:
        client.request(method, path, body, headers)
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


def ready(address, status):
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        try:
            if call(address, "GET", "/system_stats")[0] == status:
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError("ComfyUI did not start")


def login(address, username, password):
    status, body = call(address, "POST", "/auth/login", body={"username": username, "password": password})
    assert status == 200
    return json.loads(body)["access_token"]


def generate(address, token):
    graph = {
        "1": {"class_type": "EmptyImage", "inputs": {"width": 64, "height": 64, "batch_size": 1, "color": 0}},
        "2": {"class_type": "SaveImage", "inputs": {"images": ["1", 0], "filename_prefix": "isolated"}},
    }
    status, body = call(address, "POST", "/prompt", body={"prompt": graph}, token=token)
    assert status == 200
    job = json.loads(body)["prompt_id"]
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        status, body = call(address, "GET", f"/history/{job}", token=token)
        assert status == 200
        result = json.loads(body).get(job)
        if result:
            assert result["status"]["status_str"] == "success"
            return job, result["outputs"]["2"]["images"][0]["filename"]
        time.sleep(0.25)
    raise RuntimeError("Workflow did not finish")


def smoke(image, root):
    for name in ("sockets", "gateway", "gateway-run", "alice", "bob", "models"):
        (root / name).mkdir(mode=0o700)
    config = root / "gateway" / "auth.json"
    config.write_text(json.dumps({"mode": "password", "worker_socket_directory": "/worker-sockets"}))
    password = secrets.token_urlsafe(24)
    names = []

    def start(name, mounts, *args, env=None):
        container = f"comfyui-auth-{root.name}-{name}"
        options = ["docker", "run", "--detach", "--name", container, "--network", "none", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev",
                   "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1"]
        for src, dst, mode in mounts:
            options.extend(("-v", f"{src}:{dst}:{mode}"))
        for key in env or {}:
            options.extend(("-e", key))
        subprocess.run([*options, image, "--cpu", "--offline", "--disable-assets", "--disable-all-custom-nodes",
                        "--base-directory", "/data", "--models-directory", "/models", *args],
                       env={**os.environ, **(env or {})}, check=True, stdout=subprocess.DEVNULL)
        names.append(container)

    try:
        for user in ("alice", "bob"):
            key = hashlib.sha256(user.encode()).hexdigest()[:24]
            profile_socket = root / "sockets" / key
            profile_socket.mkdir(mode=0o700)
            start(user, [(root / user, "/data", "rw"), (profile_socket, "/run/comfy", "rw"),
                         (root / "models", "/models", "ro")], "--unix-socket", "/run/comfy/comfyui.sock")
            ready(profile_socket / "comfyui.sock", 200)
        address = root / "gateway-run" / "comfyui.sock"
        start("gateway", [(root / "gateway", "/data", "rw"), (root / "gateway-run", "/run/comfy", "rw"),
                          (root / "models", "/models", "ro"), (root / "sockets", "/worker-sockets", "ro")],
              "--unix-socket", "/run/comfy/comfyui.sock", "--auth-config", "/data/auth.json",
              env={"COMFYUI_AUTH_BOOTSTRAP_USERNAME": "admin", "COMFYUI_AUTH_BOOTSTRAP_PASSWORD": password})
        ready(address, 401)
        admin = login(address, "admin", password)
        for user in ("alice", "bob"):
            assert call(address, "POST", "/auth/users", token=admin, body={"username": user, "password": password})[0] == 201
        alice = login(address, "alice", password)
        bob = login(address, "bob", password)
        job, filename = generate(address, alice)
        view = "/view?" + urlencode({"filename": filename, "type": "output"})
        status, contents = call(address, "GET", view, token=alice)
        assert status == 200 and contents.startswith(b"\x89PNG")
        assert call(address, "GET", view, token=bob)[0] == 404
        assert (root / "alice" / "output" / filename).read_bytes() == contents
        assert not (root / "bob" / "output" / filename).exists()
        files_path = f"/auth/jobs/{job}/files"
        assert call(address, "GET", files_path, token=bob)[0] == 404
        status, files = call(address, "GET", files_path, token=admin)
        assert status == 200 and json.loads(files) == {
            "owner": "alice", "files": [{"kind": "output", "path": filename}],
        }
        status, jobs = call(address, "GET", "/api/jobs?status=completed", token=admin)
        assert status == 200
        media_url = json.loads(jobs)["jobs"][0]["preview_output"]["url"]
        assert call(address, "GET", media_url, token=bob)[0] == 404
        assert call(address, "GET", media_url, token=admin) == (200, contents)
        for user in ("alice", "bob"):
            directory = root / user / "input"
            directory.mkdir(exist_ok=True)
            (directory / f"{user}.png").write_bytes(contents)
        for user, token in (("alice", alice), ("bob", bob)):
            status, files = call(address, "GET", "/internal/files/input", token=token)
            assert status == 200 and json.loads(files) == [f"{user}.png [input]"]
            assert call(address, "GET", "/internal/files/output", token=token)[0] == 403
        share_path = f"/auth/resources/alice/output/{filename}"
        assert call(address, "GET", share_path, token=bob)[0] == 403
        grant = {"resource": f"output:{filename}", "subject": "bob"}
        assert call(address, "POST", "/auth/acl", body=grant, token=alice)[0] == 204
        assert call(address, "GET", share_path, token=bob) == (200, contents)
        assert call(address, "GET", share_path)[0] == 401
        assert call(address, "DELETE", "/auth/acl?" + urlencode(grant), token=alice)[0] == 204
        assert call(address, "GET", share_path, token=bob)[0] == 403
    except Exception:
        for container in names:
            subprocess.run(["docker", "logs", "--tail", "30", container], check=False)
        raise
    finally:
        for container in reversed(names):
            subprocess.run(["docker", "rm", "-f", container], check=False, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="cwg-", dir="/tmp") as directory:
        smoke(sys.argv[1], Path(directory))
