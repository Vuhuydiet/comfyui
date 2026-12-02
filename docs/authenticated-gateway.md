# Authenticated gateway

The authenticated gateway is an opt-in prototype. Use a disposable data mount
for local testing. A shared deployment requires isolation for workflow jobs
before users can safely keep private inputs and outputs on the same instance.

## Threat model

The gateway assumes the application data directory is private to the ComfyUI
process and that transport security is provided by TLS or a trusted local
proxy. Requests without a valid ComfyUI session or bearer token receive `401`.
Authenticated users receive `403` when they lack permission. User data is
stored below the profile directory selected from the authenticated username.

The gateway does not trust `comfy-user` headers. Direct clients cannot select a
profile by changing a request header when authentication is enabled.
There is no platform.comfy.org account integration.

## Test the gateway

Authentication is disabled by default. Use a JSON file selected with
`--auth-config` or `COMFYUI_AUTH_CONFIG`.

```json
{
  "mode": "password",
  "database": "default",
  "browser_origin": "https://comfy.example.net"
}
```

`default` stores the centralized authentication database as
`<user-directory>/comfyui-auth.db`. Set `database` to an absolute path when the
database should live on a separate persistent volume. The command-line flags
`--auth-mode password` and `--auth-database PATH` provide the equivalent direct
configuration.

Set `browser_origin` to the exact HTTPS origin browsers use when a local proxy
terminates TLS. ComfyUI checks that origin for cookie-authenticated writes and
WebSocket upgrades. Tailscale can limit access to the endpoint.

Create the first administrator through environment variables on the first
startup. Remove them after the account is created.

```sh
COMFYUI_AUTH_BOOTSTRAP_USERNAME=admin \
COMFYUI_AUTH_BOOTSTRAP_PASSWORD='use-a-long-unique-password' \
python main.py --auth-config gateway.json
```

The database stores password hashes and refresh-token hashes. Passwords and
tokens must not be committed to Git.

## Accounts and sessions

Administrators can list and create accounts through `/auth/users`. Browser
login uses an HttpOnly, Secure, SameSite cookie. API clients use the access
token returned by `/auth/login` in an `Authorization: Bearer` header and rotate
refresh tokens through `/auth/refresh`.

Opening the ComfyUI root while signed out redirects to `/auth/login.html`, a
self-contained login screen. The page uses the same cookie-backed login flow
as browser clients.

Reset an administrator locally with filesystem access:

```sh
python -m utils.comfyui_auth_admin --database default admin
```

The reset invalidates access and refresh tokens for that account.

## Resource policy

The HTTP gateway scopes settings, user data, and job lists to profiles.
Administrators have global queue controls. `/auth/acl` stores grants for the
file-serving routes that consult the auth database. Workflows still run with
the server process's filesystem access, including shared input and output
directories. End-to-end ACL enforcement and administrator access to every
user-owned resource are incomplete.

## Migration

Use `--auth-delete-legacy-data` only for an intentional reset after backing up
the application data mount. It deletes `user/default`, profile directories
listed in `user/users.json`, and the registry itself. Restarting with the same
auth database skips a completed reset. Shared input and output directories are
outside that reset.

## Disable during development

Omit `--auth-mode password` and do not set an authentication config with
`"mode": "password"`. Existing single-user and `--multi-user` behavior then
continues unchanged.

## Current limitation

This first implementation intentionally does not authenticate from trusted
reverse-proxy or `Tailscale-User-Login` identity headers. Tailscale may still
restrict network reachability, but ComfyUI username/password authentication is
required when the gateway is enabled.
