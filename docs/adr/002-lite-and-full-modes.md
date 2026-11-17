# ADR 002: Lite and full modes

Context: the brief's stack needs Postgres, Redis, OPA and Keycloak, which blocks quick adoption.

Decision: one codebase, two modes selected by config. Lite: SQLite, in-memory rate limit/session, static bearer tokens, Tier 1 (Tier 2 via extra). Full: Postgres, Redis, OIDC, OPA, all tiers. Storage sits behind backend interfaces (`audit`, `registry`, `approvals`, `ratelimit`, session store).

Alternatives rejected: full-stack only (adoption barrier); separate lite fork (drift).
