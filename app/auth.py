"""Opt-in local authentication and authorization for self-hosted ComfyUI.

The gateway is deliberately independent from the existing application database.
It stores only authentication state, refresh tokens, and resource ACLs in a
SQLite database under the configured user-data mount by default.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import shutil
import time
from pathlib import Path
from typing import Any

from aiohttp import web
from yarl import URL

AUTH_USER_KEY = web.AppKey("comfy.auth_user", dict)
AUTH_MANAGER_KEY = web.AppKey["AuthManager"]("comfy.auth_manager")


def create_auth_middleware(auth_manager: "AuthManager", browser_origin: str | None = None):
    if browser_origin is not None:
        origin_url = URL(browser_origin)
        if origin_url.scheme not in {"http", "https"} or str(origin_url.origin()) != browser_origin:
            raise ValueError("browser_origin must be an HTTP or HTTPS origin without a trailing slash")

    @web.middleware
    async def auth_middleware(request, handler):
        if not auth_manager.enabled:
            return await handler(request)

        path = request.path
        origin = request.headers.get("Origin")
        expected_origin = browser_origin or f"{request.scheme}://{request.host}"
        if path in {
            "/health", "/api/health", "/auth/login", "/auth/refresh", "/auth/login.html",
            "/api/auth/login", "/api/auth/refresh",
        }:
            if request.method == "POST" and origin is not None and origin != expected_origin:
                raise web.HTTPForbidden(text="Invalid browser origin")
            return await handler(request)

        principal = auth_manager.authenticate_request(request)
        if principal is None:
            if path == "/" and request.method in {"GET", "HEAD"}:
                raise web.HTTPFound("/auth/login.html", headers={"Cache-Control": "no-store"})
            if path in {"/ws", "/api/ws"}:
                return web.Response(status=401, text="Authentication required")
            return web.json_response({"error": "Authentication required"}, status=401)
        if "Authorization" not in request.headers and (
            path in {"/ws", "/api/ws"} or request.method not in {"GET", "HEAD", "OPTIONS"}
        ) and origin != expected_origin:
            raise web.HTTPForbidden(text="Invalid browser origin")
        request[AUTH_USER_KEY] = principal
        return await handler(request)

    return auth_middleware


class AuthManager:
    def __init__(self, database_path: str | None, user_directory: str):
        self.enabled = bool(database_path)
        self.database_path = database_path or ""
        if self.enabled:
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
            self._connection().close()
            self.bootstrap_from_environment()

    def _connection(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS auth_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                token_version INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES auth_users(username) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS auth_acl (
                resource TEXT NOT NULL,
                owner TEXT NOT NULL,
                subject TEXT,
                permission TEXT NOT NULL,
                public_read INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(resource, owner, subject)
            );
            CREATE TABLE IF NOT EXISTS auth_meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_resources (
                resource TEXT PRIMARY KEY,
                owner TEXT NOT NULL
            );
            """
        )
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(auth_users)")}
        if "token_version" not in columns:
            connection.execute("ALTER TABLE auth_users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0")
        connection.commit()
        return connection

    @staticmethod
    def _hash_password(password: str, salt: bytes | None = None) -> str:
        salt = salt or secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return "scrypt${}${}".format(
            base64.urlsafe_b64encode(salt).decode(),
            base64.urlsafe_b64encode(digest).decode(),
        )

    @classmethod
    def _verify_password(cls, password: str, encoded: str) -> bool:
        try:
            _, salt_text, digest_text = encoded.split("$", 2)
            salt = base64.urlsafe_b64decode(salt_text.encode())
            expected = base64.urlsafe_b64decode(digest_text.encode())
            actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError, binascii.Error):
            return False

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def has_users(self) -> bool:
        with self._connection() as connection:
            return connection.execute("SELECT 1 FROM auth_users LIMIT 1").fetchone() is not None

    def create_user(self, username: str, password: str, is_admin: bool = False) -> None:
        if not username or not password:
            raise ValueError("username and password are required")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", username):
            raise ValueError("username must contain only letters, numbers, '_' or '-'")
        if len(password) < 12:
            raise ValueError("password must contain at least 12 characters")
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO auth_users(username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)",
                (username, self._hash_password(password), int(is_admin), int(time.time())),
            )

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, password_hash, is_admin, enabled FROM auth_users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None or not row["enabled"] or not self._verify_password(password, row["password_hash"]):
            return None
        return {"username": row["username"], "is_admin": bool(row["is_admin"])}

    def issue_tokens(self, username: str) -> tuple[str, str]:
        refresh = secrets.token_urlsafe(48)
        expires_at = int(time.time()) + 30 * 24 * 60 * 60
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO auth_refresh_tokens(token_hash, username, expires_at) VALUES (?, ?, ?)",
                (self._hash_token(refresh), username, expires_at),
            )
        return self.make_access_token(username), refresh

    def resolve_access_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        # Access tokens are intentionally short-lived self-contained tokens. The
        # username and expiry are authenticated with the per-process secret.
        try:
            encoded, signature = token.split(".", 1)
            expected = hmac.new(self._signing_key(), encoded.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(base64.urlsafe_b64decode(signature), expected):
                return None
            payload = json.loads(base64.urlsafe_b64decode(encoded))
            if payload["exp"] < int(time.time()):
                return None
        except (ValueError, KeyError, TypeError, binascii.Error, json.JSONDecodeError):
            return None
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, is_admin, enabled, token_version FROM auth_users WHERE username = ?",
                (payload["sub"],),
            ).fetchone()
        if row is None or not row["enabled"] or row["token_version"] != payload.get("ver"):
            return None
        return {"username": row["username"], "is_admin": bool(row["is_admin"])}

    def make_access_token(self, username: str) -> str:
        with self._connection() as connection:
            row = connection.execute("SELECT token_version FROM auth_users WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise ValueError("unknown user")
        payload = {"sub": username, "ver": row["token_version"], "exp": int(time.time()) + 15 * 60}
        encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
        signature = hmac.new(self._signing_key(), encoded.encode(), hashlib.sha256).digest()
        return encoded + "." + base64.urlsafe_b64encode(signature).decode()

    def _signing_key(self) -> bytes:
        with self._connection() as connection:
            row = connection.execute("SELECT value FROM auth_meta WHERE key = 'signing_key'").fetchone()
            if row is None:
                key = secrets.token_bytes(32)
                connection.execute("INSERT INTO auth_meta(key, value) VALUES ('signing_key', ?)", (key,))
                return key
            return bytes(row["value"])

    def bootstrap_from_environment(self) -> None:
        username = os.environ.get("COMFYUI_AUTH_BOOTSTRAP_USERNAME")
        password = os.environ.get("COMFYUI_AUTH_BOOTSTRAP_PASSWORD")
        if username and password and not self.has_users():
            self.create_user(username, password, is_admin=True)

    def delete_legacy_data(self, user_directory: str) -> None:
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM auth_meta WHERE key = 'legacy_migration_completed'"
            ).fetchone() is not None:
                return

            data_directory = Path(user_directory)
            registry = data_directory / "users.json"
            profiles = {"default"}
            if registry.is_symlink():
                raise ValueError("Legacy profile registry must be a regular file")
            if registry.exists():
                users = json.loads(registry.read_text(encoding="utf-8"))
                if not isinstance(users, dict) or any(
                    not re.fullmatch(r"[A-Za-z0-9_-]+", user) or user.startswith("__") for user in users
                ):
                    raise ValueError("Invalid legacy profile registry")
                profiles.update(users)

            database = Path(self.database_path).resolve()
            paths = [data_directory / profile for profile in sorted(profiles)]
            if database == registry.resolve() or any(database.is_relative_to(path.resolve()) for path in paths):
                raise ValueError("Authentication database overlaps legacy profile storage")
            for path in paths:
                if path.is_symlink():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path)
            registry.unlink(missing_ok=True)
            connection.execute(
                "INSERT INTO auth_meta(key, value) VALUES ('legacy_migration_completed', ?)",
                (b"1",),
            )

    def refresh(self, refresh_token: str) -> tuple[str, str] | None:
        now = int(time.time())
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, expires_at, revoked FROM auth_refresh_tokens WHERE token_hash = ?",
                (self._hash_token(refresh_token),),
            ).fetchone()
            if row is None or row["revoked"] or row["expires_at"] < now:
                return None
            connection.execute(
                "UPDATE auth_refresh_tokens SET revoked = 1 WHERE token_hash = ?",
                (self._hash_token(refresh_token),),
            )
        _, new_refresh = self.issue_tokens(row["username"])
        return self.make_access_token(row["username"]), new_refresh

    def revoke_refresh(self, refresh_token: str) -> None:
        with self._connection() as connection:
            connection.execute(
                "UPDATE auth_refresh_tokens SET revoked = 1 WHERE token_hash = ?",
                (self._hash_token(refresh_token),),
            )

    def is_admin(self, username: str) -> bool:
        with self._connection() as connection:
            row = connection.execute("SELECT is_admin FROM auth_users WHERE username = ?", (username,)).fetchone()
        return bool(row and row["is_admin"])

    def grant_access(self, resource: str, owner: str, subject: str | None, permission: str, public_read: bool = False) -> None:
        if not resource or not owner:
            raise ValueError("resource and owner are required")
        if permission not in {"read", "write"}:
            raise ValueError("permission must be 'read' or 'write'")
        if public_read and permission != "read":
            raise ValueError("public access is read-only")
        with self._connection() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO auth_acl(resource, owner, subject, permission, public_read) VALUES (?, ?, ?, ?, ?)",
                (resource, owner, subject, permission, int(public_read)),
            )

    def list_access(self, resource: str, owner: str) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT resource, owner, subject, permission, public_read FROM auth_acl WHERE resource = ? AND owner = ?",
                (resource, owner),
            ).fetchall()
        return [dict(row) for row in rows]

    def register_resource(self, resource: str, owner: str) -> None:
        with self._connection() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO auth_resources(resource, owner) VALUES (?, ?)",
                (resource, owner),
            )

    def can_access(self, resource: str, username: str | None, permission: str) -> bool:
        with self._connection() as connection:
            owner = connection.execute(
                "SELECT owner FROM auth_resources WHERE resource = ?", (resource,)
            ).fetchone()
            if owner is None:
                return False
            if username == owner["owner"]:
                return True
            grant = connection.execute(
                "SELECT 1 FROM auth_acl WHERE resource = ? AND (subject = ? OR public_read = 1) AND (permission = ? OR permission = 'write')",
                (resource, username, permission),
            ).fetchone()
        return grant is not None

    def resource_owner(self, resource: str) -> str | None:
        with self._connection() as connection:
            row = connection.execute("SELECT owner FROM auth_resources WHERE resource = ?", (resource,)).fetchone()
        return row["owner"] if row else None

    def authenticate_request(self, request: web.Request) -> dict[str, Any] | None:
        token = request.headers.get("Authorization")
        if token is not None:
            return self.resolve_access_token(token[7:].strip()) if token.lower().startswith("bearer ") else None
        session = request.cookies.get("comfyui_session")
        if session:
            return self.resolve_access_token(session)
        return None

    def add_routes(self, routes: web.RouteTableDef) -> None:
        def require_admin(request: web.Request) -> dict[str, Any]:
            principal = request.get(AUTH_USER_KEY)
            if principal is None:
                raise web.HTTPUnauthorized(text="Authentication required")
            if not principal.get("is_admin"):
                raise web.HTTPForbidden(text="Administrator access required")
            return principal

        @routes.get("/health")
        async def health(request: web.Request) -> web.Response:
            return web.json_response({"status": "ok"})

        @routes.post("/auth/login")
        async def login(request: web.Request) -> web.Response:
            if request.content_type != "application/json":
                raise web.HTTPUnsupportedMediaType(text="Use application/json")
            body = await request.json()
            principal = self.authenticate(body.get("username", ""), body.get("password", ""))
            if principal is None:
                raise web.HTTPUnauthorized(text="Invalid credentials")
            access, refresh = self.issue_tokens(principal["username"])
            session = self.make_access_token(principal["username"])
            response = web.json_response({"access_token": access, "refresh_token": refresh, "user": principal},
                                         headers={"Cache-Control": "no-store"})
            response.set_cookie("comfyui_session", session, httponly=True, secure=True, samesite="Strict", max_age=900)
            return response

        @routes.get("/auth/login.html")
        async def login_page(request: web.Request) -> web.Response:
            return web.Response(
                text="""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ComfyUI sign in</title>
<style>body{font:16px system-ui,sans-serif;max-width:28rem;margin:10vh auto;padding:2rem}label{display:block;margin-top:1rem}input,button{box-sizing:border-box;width:100%;padding:.7rem;margin-top:.35rem}button{margin-top:1.5rem}#error{color:#b42318;min-height:1.5rem}</style></head>
<body><h1>Sign in to ComfyUI</h1><form id="login"><label>Username<input name="username" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button><p id="error" role="alert"></p></form>
<script>document.querySelector('#login').addEventListener('submit',async(e)=>{e.preventDefault();const form=new FormData(e.target);const r=await fetch('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(Object.fromEntries(form))});if(r.ok){location.href='/';}else{document.querySelector('#error').textContent='Sign-in failed.';}});</script></body></html>""",
                content_type="text/html",
            )

        @routes.post("/auth/refresh")
        async def refresh(request: web.Request) -> web.Response:
            body = await request.json()
            tokens = self.refresh(body.get("refresh_token", ""))
            if tokens is None:
                raise web.HTTPUnauthorized(text="Invalid refresh token")
            access, refresh_token = tokens
            return web.json_response({"access_token": access, "refresh_token": refresh_token})

        @routes.post("/auth/logout")
        async def logout(request: web.Request) -> web.Response:
            body = await request.json()
            self.revoke_refresh(body.get("refresh_token", ""))
            response = web.json_response({"ok": True})
            response.del_cookie("comfyui_session")
            return response

        @routes.get("/auth/me")
        async def me(request: web.Request) -> web.Response:
            return web.json_response(request[AUTH_USER_KEY])

        @routes.get("/auth/users")
        async def users(request: web.Request) -> web.Response:
            require_admin(request)
            with self._connection() as connection:
                rows = connection.execute(
                    "SELECT username, is_admin, enabled, created_at FROM auth_users ORDER BY username"
                ).fetchall()
            return web.json_response([dict(row) for row in rows])

        @routes.post("/auth/users")
        async def create_user(request: web.Request) -> web.Response:
            require_admin(request)
            body = await request.json()
            try:
                self.create_user(body.get("username", ""), body.get("password", ""), bool(body.get("is_admin", False)))
            except sqlite3.IntegrityError:
                raise web.HTTPConflict(text="User already exists")
            except ValueError as error:
                raise web.HTTPBadRequest(text=str(error))
            return web.json_response({"username": body["username"]}, status=201)

        @routes.post("/auth/users/{username}/disable")
        async def disable_user(request: web.Request) -> web.Response:
            require_admin(request)
            username = request.match_info["username"]
            with self._connection() as connection:
                connection.execute("UPDATE auth_users SET enabled = 0, token_version = token_version + 1 WHERE username = ?", (username,))
                connection.execute("UPDATE auth_refresh_tokens SET revoked = 1 WHERE username = ?", (username,))
            return web.Response(status=204)

        @routes.get("/auth/acl")
        async def list_acl(request: web.Request) -> web.Response:
            principal = request.get(AUTH_USER_KEY)
            resource = request.rel_url.query.get("resource", "")
            owner = request.rel_url.query.get("owner") or principal["username"]
            if owner != principal["username"] and not principal.get("is_admin"):
                raise web.HTTPForbidden(text="Administrator access required")
            return web.json_response(self.list_access(resource, owner))

        @routes.post("/auth/acl")
        async def grant_acl(request: web.Request) -> web.Response:
            principal = request.get(AUTH_USER_KEY)
            body = await request.json()
            owner = body.get("owner") or principal["username"]
            if owner != principal["username"] and not principal.get("is_admin"):
                raise web.HTTPForbidden(text="Administrator access required")
            try:
                self.grant_access(
                    body.get("resource", ""), owner, body.get("subject"),
                    body.get("permission", "read"), bool(body.get("public_read", False)),
                )
            except ValueError as error:
                raise web.HTTPBadRequest(text=str(error))
            return web.Response(status=204)


def auth_database_path(configured_path: str | None, user_directory: str) -> str | None:
    if not configured_path:
        return None
    if configured_path == "default":
        return os.path.join(user_directory, "comfyui-auth.db")
    return os.path.abspath(configured_path)


def load_auth_config(path: str | None) -> dict[str, Any]:
    path = path or os.environ.get("COMFYUI_AUTH_CONFIG")
    if not path:
        return {}
    with open(path, encoding="utf-8") as config_file:
        config = json.load(config_file)
    if not isinstance(config, dict):
        raise ValueError("Authentication configuration must be a JSON object")
    return config


def password_mode_enabled(cli_mode, config):
    mode = config.get("mode", "disabled") if cli_mode == "disabled" else cli_mode
    if mode not in ("disabled", "password"):
        raise ValueError(f"Unsupported authentication mode: {mode}")
    return mode == "password"
