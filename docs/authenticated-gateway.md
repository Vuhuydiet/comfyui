# Authenticated gateway

The authenticated gateway is an opt-in username/password boundary for a
self-hosted ComfyUI instance. Tailscale or another network control may limit
who can reach the port, while ComfyUI authenticates each user and applies
profile ownership checks.

## Threat model

The gateway assumes the application data directory is private to the ComfyUI
process and that transport security is provided by TLS or a trusted local
proxy. Requests without a valid ComfyUI session or bearer token receive `401`.
Authenticated users receive `403` when they lack permission. User data is
stored below the profile directory selected from the authenticated username.

The gateway does not trust `comfy-user` headers. Direct clients cannot select a
profile by changing a request header when authentication is enabled.
There is no platform.comfy.org account integration.

## Enable the gateway

Authentication is disabled by default. Use a JSON file selected with
`--auth-config` or `COMFYUI_AUTH_CONFIG`.

```json
{
  "mode": "password",
  "database": "default"
}
```

`default` stores the centralized authentication database as
`<user-directory>/comfyui-auth.db`. Set `database` to an absolute path when the
database should live on a separate persistent volume. The command-line flags
`--auth-mode password` and `--auth-database PATH` provide the equivalent direct
configuration.

Create the first administrator through environment variables on the first
startup. Remove them after the account is created.

```sh
COMFYUI_AUTH_BOOTSTRAP_USERNAME=admin \
COMFYUI_AUTH_BOOTSTRAP_PASSWORD='use-a-long-unique-password' \
python main.py --auth-mode password --auth-delete-legacy-data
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
python utils/comfyui_auth_admin.py --database default admin
```

The reset invalidates refresh tokens for that account.

## Resource policy

Models and read-only metadata remain shared. Settings, workflows, uploads,
outputs, generated files, queue entries, and history resolve through the
authenticated profile. Ordinary users see their own queue and history.
Administrators can inspect and control global queue state and user data.

Resource ACLs are managed through `/auth/acl`. Uploaded and generated files
are registered against their submitting profile. Owners and administrators can
grant named-user read/write access or public read access. Public writes are not
enabled.

## Migration

Enabling authentication is an explicit migration boundary. Existing profile
data is not silently mapped into authenticated accounts. Operators must back up
the application data mount before enabling the gateway because the planned
migration policy deletes legacy profile data.

## Disable during development

Omit `--auth-mode password` and do not set an authentication config with
`"mode": "password"`. Existing single-user and `--multi-user` behavior then
continues unchanged.

## Current limitation

This first implementation intentionally does not authenticate from trusted
reverse-proxy or `Tailscale-User-Login` identity headers. Tailscale may still
restrict network reachability, but ComfyUI username/password authentication is
required when the gateway is enabled.
