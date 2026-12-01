# Authenticated gateway design note

The gateway places the authentication boundary inside the ComfyUI HTTP and
WebSocket server. Tailscale can restrict network reachability, but it is not an
identity provider in this design. ComfyUI validates username/password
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

The request middleware runs before route handlers and WebSocket handshakes. It
rejects missing credentials with `401`, checks browser cookie mutations with a
CSRF token, and leaves only login, refresh, static frontend assets, and health
checks and ACL-approved public file views reachable without a principal. Queue and history records are tagged
with their submitting profile, while administrators retain global operational
access. Uploaded and generated files are registered in the auth database and
the `/view` route checks ownership or an ACL grant before serving them. Public
read grants are evaluated before an unauthenticated `/view` request is served.

Trusted reverse-proxy identity headers, including `Tailscale-User-Login`, are
intentionally outside this first implementation. Adding them later requires a
separate trust-source configuration and must never fall back to arbitrary
client-supplied headers.
