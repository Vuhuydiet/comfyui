# Authenticated gateway

The authenticated gateway uses one private workflow worker per account. Use a
disposable data mount while verifying worker provisioning and permissions.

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
  "browser_origin": "https://comfy.example.net",
  "worker_socket_directory": "/run/comfy-workers"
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

## Run a worker

Run the gateway and workers as separate processes. Provision one rootless
Podman container per account, using an image built from this checkout with the
runtime and any approved custom nodes installed. The gateway needs access to
the worker socket directory and its own auth and profile data. Each worker
needs only its own socket subdirectory and writable file storage, plus a
read-only mount of the shared models. Never mount the gateway data directory,
another account's files, or a container runtime socket into a worker.

For a disposable CPU test on Linux, set `username`, `sockets`, `profiles`,
`models`, and `worker_image` to the account and local paths for the instance.
Keep the socket directory path short to fit Unix socket address limits.

```sh
key=$(printf '%s' "$username" | sha256sum | cut -c1-24)
install -d -m 700 "$sockets/$key" "$profiles/$key" \
  "$profiles/$key/input" "$profiles/$key/output" \
  "$profiles/$key/user" "$profiles/$key/previews"
podman run --rm --pull=never --network=none --userns=keep-id \
  --cap-drop=all --security-opt=no-new-privileges --read-only \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,nosuid,nodev \
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$sockets/$key:/run/comfy-worker:rw" \
  -v "$profiles/$key:/worker:rw" \
  -v "$models:/opt/ComfyUI/models:ro" \
  --entrypoint python "$worker_image" /opt/ComfyUI/main.py \
  --unix-socket /run/comfy-worker/comfyui.sock \
  --cpu --offline --disable-assets --disable-auto-launch \
  --input-directory /worker/input --output-directory /worker/output \
  --user-directory /worker/user --previews-directory /worker/previews \
  --temp-directory /tmp/comfy-worker
```

Run only one worker against each socket directory. After a worker exits, remove
its stale socket before restarting it. A CUDA setup also needs the host's GPU
device mapping. Verify the mount and device configuration on a disposable host
before using it with production data.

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

The gateway scopes settings, user data, and job lists to profiles. Worker file
routes use the signed-in account's socket. A missing worker makes job and media
requests return `503`. The gateway runs one worker job at a time, and
administrators have global queue controls. The worker validates the workflow
after submission. Results and terminal events return through the gateway.

Sharing and administrator access to files across worker mounts still need
integration. Live worker previews, frontend extensions, and nodes that need
network access or a host-side service also need additional work. The gateway
keeps the active queue slot if it cannot confirm a worker job has finished.
Restart the gateway with workers idle because the shared queue is in memory.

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
