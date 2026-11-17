# ADR 005: Versioning and release

Context: the brief is large; an all-or-nothing release delays feedback.

Decision: SemVer with phased releases: v0.1 alpha (M0-M5), v0.2 (M6-M7), v0.3 (M8), v1.0 (M9). Publish via GitHub Actions trusted publishing (OIDC, no stored token), TestPyPI first. Agents do not commit; maintainers commit and tag.

Alternatives rejected: single v1.0 release; long-lived PyPI API tokens.
