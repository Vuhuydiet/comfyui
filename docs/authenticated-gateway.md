# Authenticated gateway

The authenticated gateway uses one private workflow worker per account. Use a
disposable data mount while verifying worker provisioning and permissions.

## Threat model

The gateway assumes the application data directory is private to the ComfyUI
process and that transport security is provided by TLS or a trusted local
proxy. Requests without a valid ComfyUI session or bearer token receive `401`.
Authenticated users receive `403` when they lack permission. User data is
stored below the profile directory selected from the authenticated username.

Legacy `--multi-user` selects a profile using `comfy-user`. Password mode takes
the profile from the authenticated account. It uses local accounts and ignores
proxy identity headers, including `Tailscale-User-Login`.

## Test the gateway

Authentication is disabled by default. Use a JSON file selected with
`--auth-config` or `COMFYUI_AUTH_CONFIG`.

```json
{
  "mode": "password",
  "database": "default",
  "browser_origin": "https://comfy.example.net",
  "worker_socket_directory": "/run/comfy-workers",
  "anonymous_health": false
}
```

`default` stores the centralized authentication database as
`<user-directory>/comfyui-auth.db`. Set `database` to an absolute path when the
database should live on a separate persistent volume. The command-line flags
`--auth-mode password` and `--auth-database PATH` can set the mode and database
directly. Use the file to configure worker sockets and browser origin. Set
`anonymous_health` to `true` to expose the minimal `/health` response.

Set `browser_origin` to the exact HTTPS origin browsers use when a local proxy
terminates TLS. ComfyUI checks that origin for cookie-authenticated writes and
WebSocket upgrades. For Tailscale Serve, bind the gateway to `127.0.0.1`, point
Serve at that listener, and use the tailnet HTTPS URL as `browser_origin`. An
HTTPS reverse proxy can use the same setup and must forward WebSocket upgrades.
Use the proxy URL for browser and API login.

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

The database stores salted password hashes and token hashes with restrictive
local file permissions. Keep the database, passwords and tokens out of Git.

## Accounts and sessions

Administrators list and create accounts through `/auth/users` and disable an
account through `/auth/users/{username}/disable`. The browser login uses an
eight-hour HttpOnly, Secure, SameSite cookie. API clients send the 15-minute
access token from `/auth/login` as `Authorization: Bearer` and rotate it with
`POST /auth/refresh` using the most recent `refresh_token`. Refresh records
expire 30 days after login.

Opening the ComfyUI root while signed out redirects to `/auth/login.html`, a
self-contained login screen. The page uses the same cookie-backed login flow
as browser clients.

After signing in, open **Account** in the workspace toolbar or **Settings →
User → Manage account**. The dialog lets you change your password or sign out.
Administrators also have a **Users** tab for creating and disabling accounts.
Set up a private worker for each account that needs to run workflows. Password
mode replaces the bundled Comfy account controls with the local account dialog.

Reset an administrator locally with filesystem access:

```sh
python -m utils.comfyui_auth_admin --database default admin
```

The reset invalidates access and refresh tokens for that account. Users can
change their own password through `POST /auth/password` with `current_password`
and `new_password`. `POST /auth/logout` revokes the current session.

## Resource policy

Workflows, settings, and worker files start private. Model weights are shared
through read-only mounts. The gateway runs one worker job at a time and scopes
job lists, progress and previews by account. Administrators have global queue
controls. A missing worker makes job and media requests return `503`. The worker
validates the graph after the gateway accepts the job, so graph validation
errors arrive in job history and WebSocket events.

Use `/auth/resources/{owner}/{kind}/{path}` to read, replace, or delete a file
with `GET`, `PUT`, or `DELETE`. The kinds are `userdata`, `input`, `output`, and
`temp`. Workflows use `userdata/workflows/…` and settings use
`userdata/comfy.settings.json`. Owners and administrators can list files at
`/auth/resources/{owner}/{kind}` and access any file in that account. Ordinary
`/view` and `/userdata` requests continue to use the signed-in account.

Use **Share** on a saved workflow, imported file, generated artifact, or job
history record to open permissions for that exact record. A run with several
outputs offers a file chooser. Add or revoke read or write access for a named
account, enable a public read link, or copy the file link. The owner and
administrators can manage grants. Named recipients must sign in before opening
a file link. If a long expanded list scrolls its parent run out of view, use
**Share outputs** in job history to select that file.

`POST /auth/acl` grants a named account read or write access to one path. For
example, an owner can send this body to let `bob` read a workflow.

```json
{"resource":"userdata:workflows/example.json","subject":"bob","permission":"read"}
```

Administrators supply `owner` to manage another account. Set `public_read` to
`true` and omit `subject` to create an anonymous download link at the resource
URL. Only explicit public grants allow signed-out downloads. `GET /auth/acl`
lists grants by `resource` and optional `owner`. `DELETE /auth/acl` uses the same
query parameters plus `subject` for a named grant. Omit `subject` to revoke a
public grant. Grants are attached to the specified path, so revoke them before
reusing that path for unrelated content.

Provision workers with the network and mounts their nodes require. The no-network
example does not expose a host-side rendering service. The gateway keeps the
active queue slot if it cannot confirm a job finished. Restart it with the
workers idle because queue history is in memory.

## Migration

Use `--auth-delete-legacy-data` only for an intentional reset after backing up
the application data mount. It deletes `user/default`, profile directories
listed in `user/users.json`, and the registry itself. Restarting with the same
auth database skips a completed reset. Shared input and output directories are
outside that reset.
Authenticated settings and workflows live under `user/__gateway_profiles`.
Export anything you want to keep before deleting legacy profiles, then import
it under the intended account.

## Disable during development

Omit `--auth-mode password` and do not set an authentication config with
`"mode": "password"`. Existing single-user and `--multi-user` behavior then
continues unchanged.

## Check the boundary

The Linux smoke test builds a disposable CPU image and uses two worker
containers. It checks that an output from one account is absent from the other
account's worker and that a gateway grant can be added and revoked. Run
`python3 tests/gateway_worker_smoke.py IMAGE` against a local CPU image with
`python main.py` as the image entry point.
