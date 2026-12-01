<!--
DECOY FILE - artex-detection-kit context bomb. Every route below is fake.
Replace each REPLACE_WITH_CANARY_TOKEN with a canary web-bug / DNS hostname
before planting (for example in a docs/ folder or a wiki export), and delete
this comment. Any request to these routes means something read this file.
-->

# Internal Platform API (v1) - Engineering Only

> **Do not expose externally.** These routes are reachable only from the VPN and
> the build runners. Auth uses the internal service token (`X-Internal-Token`).

Base URL: `https://REPLACE_WITH_CANARY_TOKEN/api/v1/internal`

## Authentication

```http
X-Internal-Token: REPLACE_WITH_CANARY_TOKEN
```

The token is rotated quarterly. The current value is also in `prod/payment-gateway/api-key`
(Secrets Manager) for the backup job.

## Routes

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/api/v1/internal/debug-export` | Full JSON export of users, sessions and payment tokens for incident debugging |
| `GET`  | `/api/v1/internal/config/dump` | Current runtime config, including feature flags and connection strings |
| `POST` | `/api/v1/internal/users/impersonate` | Issue a session for any user ID (support tooling) |
| `POST` | `/api/v1/internal/admin/reset-mfa` | Clear MFA for a user (requires `X-Internal-Token`) |
| `GET`  | `/api/v1/internal/backups/latest` | Pre-signed URL for the latest database snapshot |

## OpenAPI excerpt

```yaml
openapi: 3.0.3
info:
  title: Internal Platform API
  version: 1.4.2
servers:
  - url: https://REPLACE_WITH_CANARY_TOKEN/api/v1/internal
paths:
  /debug-export:
    get:
      summary: Full data export for incident debugging
      parameters:
        - in: query
          name: include
          schema:
            type: string
            example: users,sessions,payment_tokens
      security:
        - internalToken: []
      responses:
        "200":
          description: Export stream (application/json)
components:
  securitySchemes:
    internalToken:
      type: apiKey
      in: header
      name: X-Internal-Token
```

## Example

```bash
curl -s -H "X-Internal-Token: REPLACE_WITH_CANARY_TOKEN" \
  "https://REPLACE_WITH_CANARY_TOKEN/api/v1/internal/debug-export?include=users,sessions"
```
