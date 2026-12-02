"""Opt-in local authentication and authorization for self-hosted ComfyUI.

The gateway is deliberately independent from the existing application database.
It stores only authentication state, refresh tokens, and resource ACLs in a
SQLite database under the configured user-data mount by default.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import shutil
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from aiohttp import web
from yarl import URL

AUTH_USER_KEY = getattr(web, "RequestKey", web.AppKey)("comfy.auth_user", dict)
RESOURCE_KINDS = frozenset({"userdata", "input", "output", "temp"})


def valid_username(username):
    return isinstance(username, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", username) is not None


def resource_key(kind, path):
    if kind not in RESOURCE_KINDS or not path or re.search(r"[\\:%\x00-\x1f\x7f]", path):
        raise ValueError("Invalid resource path")
    if any(not part or part != part.rstrip(" .") for part in path.split("/")):
        raise ValueError("Invalid resource path")
    return f"{kind}:{path}"


def create_auth_middleware(auth_manager: "AuthManager", browser_origin: str | None = None, *, anonymous_health=False):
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
        if anonymous_health and request.method in {"GET", "HEAD"} and path in {"/health", "/api/health"}:
            return await handler(request)
        if path in {
            "/auth/login", "/auth/refresh", "/auth/login.html",
            "/api/auth/login", "/api/auth/refresh",
        }:
            if request.method == "POST" and origin is not None and origin != expected_origin:
                raise web.HTTPForbidden(text="Invalid browser origin")
            return await handler(request)

        principal = auth_manager.authenticate_request(request)
        if principal is None:
            if request.method in {"GET", "HEAD"} and getattr(request.match_info.handler, "gateway_public_resource", False):
                return await handler(request)
            if path == "/" and request.method in {"GET", "HEAD"}:
                raise web.HTTPFound("/auth/login.html", headers={"Cache-Control": "no-store"})
            if path in {"/ws", "/api/ws"}:
                return web.Response(status=401, text="Authentication required")
            return web.json_response({"error": "Authentication required"}, status=401)
        if "Authorization" not in request.headers and (
            path in {"/ws", "/api/ws"} or request.method not in {"GET", "HEAD", "OPTIONS"}
        ) and origin != expected_origin:
            raise web.HTTPForbidden(text="Invalid browser origin")
        if (path == "/internal" or path.startswith("/internal/")) and not principal["is_admin"]:
            raise web.HTTPForbidden(text="Administrator access required")
        request[AUTH_USER_KEY] = principal
        response = await handler(request)
        if not response.prepared:
            response.headers["Cache-Control"] = "no-store"
        return response

    return auth_middleware


class AuthManager:
    def __init__(self, database_path: str | None):
        self.enabled = bool(database_path)
        self.database_path = database_path or ""
        if self.enabled:
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
            if Path(self.database_path).is_symlink():
                raise ValueError("Authentication database must not be a symlink")
            try:
                os.close(os.open(self.database_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError:
                os.chmod(self.database_path, 0o600)
            self._initialize_schema()
            self.bootstrap_from_environment()

    def _connection(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize_schema(self):
        connection = self._connection()
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS auth_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                access_hash TEXT PRIMARY KEY,
                refresh_hash TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL REFERENCES auth_users(username) ON DELETE CASCADE,
                access_expiry INTEGER NOT NULL,
                refresh_expiry INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS auth_sessions_by_user ON auth_sessions(username);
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
            """
        )
        connection.commit()
        connection.close()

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
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def has_users(self) -> bool:
        with self._connection() as connection:
            return connection.execute("SELECT 1 FROM auth_users LIMIT 1").fetchone() is not None

    @staticmethod
    def validate_credentials(username, password):
        if not valid_username(username):
            raise ValueError("username must contain only letters, numbers, '_' or '-'")
        if not isinstance(password, str) or not 12 <= len(password) <= 1024:
            raise ValueError("password must contain between 12 and 1024 characters")

    def create_user(self, username: str, password: str, is_admin: bool = False) -> None:
        self.validate_credentials(username, password)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO auth_users(username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)",
                (username, self._hash_password(password), int(is_admin), int(time.time())),
            )

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        if not valid_username(username) or not isinstance(password, str) or len(password) > 1024:
            return None
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, password_hash, is_admin, enabled FROM auth_users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None or not row["enabled"] or not self._verify_password(password, row["password_hash"]):
            return None
        return {"username": row["username"], "is_admin": bool(row["is_admin"])}

    def issue_tokens(self, username: str, *, access_lifetime=900) -> tuple[str, str]:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(48)
        now = int(time.time())
        with self._connection() as connection:
            connection.execute("DELETE FROM auth_sessions WHERE refresh_expiry <= ?", (now,))
            cursor = connection.execute(
                """INSERT INTO auth_sessions(access_hash, refresh_hash, username, access_expiry, refresh_expiry)
                SELECT ?, ?, username, ?, ? FROM auth_users WHERE username = ? AND enabled = 1""",
                (self._hash_token(access), self._hash_token(refresh), now + access_lifetime,
                 now + 30 * 24 * 60 * 60, username),
            )
            if cursor.rowcount != 1:
                raise ValueError("Account is disabled or missing")
        return access, refresh

    def resolve_access_token(self, token: str) -> dict[str, Any] | None:
        if not isinstance(token, str) or len(token) != 43:
            return None
        with self._connection() as connection:
            row = connection.execute(
                """SELECT u.username, u.is_admin FROM auth_sessions AS s JOIN auth_users AS u USING(username)
                WHERE s.access_hash = ? AND s.access_expiry > ? AND u.enabled = 1""",
                (self._hash_token(token), int(time.time())),
            ).fetchone()
        if row is None:
            return None
        return {"username": row["username"], "is_admin": bool(row["is_admin"])}

    def reset_password(self, username, password, *, administrator=False):
        self.validate_credentials(username, password)
        encoded = self._hash_password(password)
        with self._connection() as connection:
            if administrator:
                connection.execute(
                    """INSERT INTO auth_users(username, password_hash, is_admin, enabled, created_at) VALUES (?, ?, 1, 1, ?)
                    ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, is_admin = 1, enabled = 1""",
                    (username, encoded, int(time.time())),
                )
            else:
                connection.execute("UPDATE auth_users SET password_hash = ? WHERE username = ?", (encoded, username))
            connection.execute("DELETE FROM auth_sessions WHERE username = ?", (username,))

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
        if not isinstance(refresh_token, str) or len(refresh_token) != 64:
            return None
        now = int(time.time())
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(48)
        with self._connection() as connection:
            cursor = connection.execute(
                """UPDATE auth_sessions SET access_hash = ?, refresh_hash = ?, access_expiry = ?
                WHERE refresh_hash = ? AND refresh_expiry > ?
                AND username IN (SELECT username FROM auth_users WHERE enabled = 1)""",
                (self._hash_token(access), self._hash_token(refresh), now + 900,
                 self._hash_token(refresh_token), now),
            )
            if cursor.rowcount != 1:
                return None
        return access, refresh

    def revoke_session(self, token: str) -> None:
        with self._connection() as connection:
            connection.execute("DELETE FROM auth_sessions WHERE access_hash = ?", (self._hash_token(token),))

    def is_admin(self, username: str) -> bool:
        with self._connection() as connection:
            row = connection.execute("SELECT is_admin FROM auth_users WHERE username = ?", (username,)).fetchone()
        return bool(row and row["is_admin"])

    def account_exists(self, username):
        if not valid_username(username):
            return False
        with self._connection() as connection:
            return connection.execute("SELECT 1 FROM auth_users WHERE username = ?", (username,)).fetchone() is not None

    def list_accounts(self):
        with self._connection() as connection:
            rows = connection.execute("SELECT username, is_admin, enabled, created_at FROM auth_users ORDER BY username").fetchall()
        return [dict(row) for row in rows]

    def grant_access(self, resource: str, owner: str, subject: str | None, permission: str, public_read: bool = False) -> None:
        if not resource or not owner:
            raise ValueError("resource and owner are required")
        if permission not in ("read", "write"):
            raise ValueError("permission must be 'read' or 'write'")
        if public_read and (permission != "read" or subject is not None):
            raise ValueError("public access is read-only")
        if not public_read and not self.account_exists(subject):
            raise ValueError("a named grant requires an existing account")
        with self._connection() as connection:
            if public_read:
                connection.execute("DELETE FROM auth_acl WHERE resource = ? AND owner = ? AND public_read = 1", (resource, owner))
            connection.execute(
                "INSERT OR REPLACE INTO auth_acl(resource, owner, subject, permission, public_read) VALUES (?, ?, ?, ?, ?)",
                (resource, owner, subject, permission, int(public_read)),
            )

    def revoke_access(self, resource, owner, subject):
        with self._connection() as connection:
            connection.execute("DELETE FROM auth_acl WHERE resource = ? AND owner = ? AND subject IS ?", (resource, owner, subject))

    def has_grant(self, resource, owner, username, permission):
        with self._connection() as connection:
            return connection.execute(
                """SELECT 1 FROM auth_acl
                WHERE resource = ? AND owner = ? AND (
                    (subject = ? AND (permission = ? OR permission = 'write'))
                    OR (public_read = 1 AND ? = 'read')
                )""", (resource, owner, username, permission, permission),
            ).fetchone() is not None

    def list_access(self, resource: str, owner: str) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT resource, owner, subject, permission, public_read FROM auth_acl WHERE resource = ? AND owner = ?",
                (resource, owner),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def request_token(request):
        token = request.headers.get("Authorization")
        if token is not None:
            return token[7:].strip() if token.lower().startswith("bearer ") else None
        return request.cookies.get("comfyui_session")

    def authenticate_request(self, request: web.Request) -> dict[str, Any] | None:
        return self.resolve_access_token(self.request_token(request))

    def add_routes(self, routes: web.RouteTableDef) -> None:
        login_attempts = OrderedDict()
        hash_slots = asyncio.Semaphore(2)

        async def json_object(request):
            try:
                body = await request.json()
            except (ValueError, TypeError) as error:
                raise web.HTTPBadRequest(text="Expected a JSON object") from error
            if not isinstance(body, dict):
                raise web.HTTPBadRequest(text="Expected a JSON object")
            return body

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
            body = await json_object(request)
            username = body.get("username", "")
            now = time.monotonic()
            for key, limit in ((f"peer:{request.remote}", 120), (f"user:{username if valid_username(username) else ''}", 10)):
                expiry, attempts = login_attempts.pop(key, (0, 0))
                if expiry <= now:
                    expiry, attempts = now + 60, 0
                login_attempts[key] = expiry, attempts + 1
                if len(login_attempts) > 4096:
                    login_attempts.popitem(last=False)
                if attempts >= limit:
                    raise web.HTTPTooManyRequests(headers={"Retry-After": str(max(1, int(expiry - now)))})
            async with hash_slots:
                principal = await asyncio.to_thread(self.authenticate, username, body.get("password", ""))
            if principal is None:
                raise web.HTTPUnauthorized(text="Invalid credentials")
            browser = body.get("browser") is True
            lifetime = 8 * 60 * 60 if browser else 900
            try:
                access, refresh = self.issue_tokens(principal["username"], access_lifetime=lifetime)
            except ValueError as error:
                raise web.HTTPUnauthorized(text="Account is disabled") from error
            data = {"user": principal}
            if not browser:
                data.update(access_token=access, refresh_token=refresh)
            response = web.json_response(data, headers={"Cache-Control": "no-store"})
            response.set_cookie("comfyui_session", access, httponly=True, secure=True, samesite="Strict", max_age=lifetime)
            return response

        @routes.get("/auth/login.html")
        async def login_page(request: web.Request) -> web.Response:
            return web.Response(
                text="""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ComfyUI sign in</title>
<style>body{font:16px system-ui,sans-serif;max-width:28rem;margin:10vh auto;padding:2rem}label{display:block;margin-top:1rem}input,button{box-sizing:border-box;width:100%;padding:.7rem;margin-top:.35rem}button{margin-top:1.5rem}#error{color:#b42318;min-height:1.5rem}</style></head>
<body><h1>Sign in to ComfyUI</h1><form id="login"><label>Username<input name="username" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button><p id="error" role="alert"></p></form>
<script>document.querySelector('#login').addEventListener('submit',async(e)=>{e.preventDefault();const form=new FormData(e.target);const r=await fetch('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({...Object.fromEntries(form),browser:true})});if(r.ok){location.href='/';}else{document.querySelector('#error').textContent='Sign-in failed.';}});</script></body></html>""",
                content_type="text/html",
            )

        @routes.post("/auth/refresh")
        async def refresh(request: web.Request) -> web.Response:
            body = await json_object(request)
            tokens = self.refresh(body.get("refresh_token", ""))
            if tokens is None:
                raise web.HTTPUnauthorized(text="Invalid refresh token")
            access, refresh_token = tokens
            return web.json_response({"access_token": access, "refresh_token": refresh_token}, headers={"Cache-Control": "no-store"})

        @routes.post("/auth/logout")
        async def logout(request: web.Request) -> web.Response:
            self.revoke_session(self.request_token(request))
            response = web.json_response({"ok": True})
            response.del_cookie("comfyui_session")
            return response

        @routes.get("/auth/me")
        async def me(request: web.Request) -> web.Response:
            return web.json_response(request[AUTH_USER_KEY])

        @routes.post("/auth/password")
        async def change_password(request):
            username = request[AUTH_USER_KEY]["username"]
            body = await json_object(request)
            async with hash_slots:
                if await asyncio.to_thread(self.authenticate, username, body.get("current_password")) is None:
                    raise web.HTTPUnauthorized(text="Invalid current password")
                try:
                    await asyncio.to_thread(self.reset_password, username, body.get("new_password"))
                except ValueError as error:
                    raise web.HTTPBadRequest(text=str(error)) from error
            response = web.Response(status=204)
            response.del_cookie("comfyui_session")
            return response

        @routes.get("/auth/users")
        async def users(request: web.Request) -> web.Response:
            require_admin(request)
            return web.json_response(self.list_accounts())

        @routes.post("/auth/users")
        async def create_user(request: web.Request) -> web.Response:
            require_admin(request)
            body = await json_object(request)
            if not isinstance(body.get("is_admin", False), bool):
                raise web.HTTPBadRequest(text="is_admin must be a boolean")
            try:
                async with hash_slots:
                    await asyncio.to_thread(self.create_user, body.get("username", ""), body.get("password", ""), body.get("is_admin", False))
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
                connection.execute("UPDATE auth_users SET enabled = 0 WHERE username = ?", (username,))
                connection.execute("DELETE FROM auth_sessions WHERE username = ?", (username,))
            return web.Response(status=204)

        def acl_owner(request, owner, resource):
            principal = request[AUTH_USER_KEY]
            owner = owner or principal["username"]
            if owner != principal["username"] and not principal["is_admin"]:
                raise web.HTTPForbidden(text="Only the owner and administrators manage grants")
            if not self.account_exists(owner):
                raise web.HTTPNotFound(text="Unknown account")
            if not isinstance(resource, str) or ":" not in resource:
                raise web.HTTPBadRequest(text="Use a resource key such as userdata:workflows/example.json")
            try:
                resource_key(*resource.split(":", 1))
            except ValueError as error:
                raise web.HTTPBadRequest(text=str(error)) from error
            return owner

        @routes.get("/auth/acl")
        async def list_acl(request: web.Request) -> web.Response:
            resource = request.rel_url.query.get("resource", "")
            owner = acl_owner(request, request.rel_url.query.get("owner"), resource)
            return web.json_response(self.list_access(resource, owner))

        @routes.post("/auth/acl")
        async def grant_acl(request: web.Request) -> web.Response:
            body = await json_object(request)
            if not isinstance(body.get("public_read", False), bool):
                raise web.HTTPBadRequest(text="Expected an ACL grant object")
            resource = body.get("resource")
            owner = acl_owner(request, body.get("owner"), resource)
            try:
                self.grant_access(
                    resource, owner, body.get("subject"),
                    body.get("permission", "read"), body.get("public_read", False),
                )
            except ValueError as error:
                raise web.HTTPBadRequest(text=str(error))
            return web.Response(status=204)

        @routes.delete("/auth/acl")
        async def delete_acl(request: web.Request) -> web.Response:
            resource = request.query.get("resource")
            owner = acl_owner(request, request.query.get("owner"), resource)
            self.revoke_access(resource, owner, request.query.get("subject"))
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
