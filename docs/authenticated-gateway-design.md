# Authenticated gateway design note

The prototype places the authentication boundary inside the ComfyUI HTTP and
WebSocket server. Tailscale restricts network reachability. ComfyUI validates username/password
credentials, creates a short-lived signed access token, and records a rotated
refresh token in the centralized auth database.

Every authenticated principal maps directly to a profile directory using a
validated username. Existing `comfy-user` headers remain available only when
the gateway is disabled, preserving legacy single-user and multi-user behavior.

The auth database is separate from the application database and lives under
the persistent data mount by default. It stores account state, token state, and
resource grants. Password hashes use a memory-hard `scrypt` derivation with a
per-password salt. Access-token signing material is generated once and stored
in the auth database.

Request middleware authenticates HTTP requests and WebSocket handshakes.
Cookie-authenticated writes and WebSocket upgrades must have the expected
browser origin. The server keys WebSocket connections by account and client ID.
Queue and history records track their submitting profile and administrators
retain global queue access. `/view` checks the auth database before serving
registered files, including files with public-read grants.

The HTTP checks do not cover workflow execution. Built-in nodes use shared
filesystem paths and custom nodes run in the server process. A shared
deployment needs an execution boundary with per-account filesystem access and
read-only shared models. An isolated worker can receive the job inputs and
report generated files back to the gateway for ownership and sharing checks.

Trusted reverse-proxy identity headers, including `Tailscale-User-Login`, are
intentionally outside this first implementation. Adding them later requires a
separate trust-source configuration and must never fall back to arbitrary
client-supplied headers.
