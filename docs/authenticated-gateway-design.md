# Authenticated gateway design note

The gateway places the authentication boundary inside the ComfyUI HTTP and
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
retain global queue access.

The gateway sends each job to the submitting account's worker over a Unix
socket derived from the username. The worker validates and executes the graph.
The gateway does not load custom node code in password mode. Node metadata,
uploads, and file views use the same account socket, without forwarding gateway
credentials. The queue waits for a terminal history record before dispatching
the next job. An unavailable worker cannot fall back to local execution.

Filesystem isolation comes from the worker container's mounts. Each worker
gets its own input, output, and runtime data, plus shared read-only models. Keep
the socket directory private to the gateway and give each worker access only to
its socket subdirectory. A cross-account share must go through the gateway so
the workers never need access to another account's filesystem.

Trusted reverse-proxy identity headers, including `Tailscale-User-Login`, are
intentionally outside this first implementation. Adding them later requires a
separate trust-source configuration and must never fall back to arbitrary
client-supplied headers.
