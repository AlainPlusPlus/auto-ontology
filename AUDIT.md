# Cybersecurity Audit Report

**Repository:** [AlainPlusPlus/auto-ontology](https://github.com/AlainPlusPlus/auto-ontology)  
**Audit branch:** [`audit`](https://github.com/AlainPlusPlus/auto-ontology/tree/audit)  
**Audit scope:** Repository configuration, authentication and authorization, secret handling, application boundaries, containers, CI/CD, dependencies, and code-review hotspots  
**Repository ID:** `1476112912`  
**Baseline commit/branch ref:** `086b25ec1dbaa8f5911fb746f691d113654b650c`  
**Audit date:** 2026-11-29  
**Overall posture:** **Moderate risk** — the project has several strong controls, but deployment defaults and trust-boundary assumptions need hardening.

> This is a static, GitHub-visible audit. It does not replace dynamic testing, secret-scanning, a dependency/SBOM scan, Kubernetes penetration testing, or database security review.

## Executive Summary

The repository is a public fork of NVIDIA's `NVIDIA/auto-ontology`. It contains Python/FastAPI, Next.js, PostgreSQL/pgvector, Docker, Helm, and MCP components. It includes useful security practices such as non-root containers, secret-separated environment configuration, explicit route guards, migration separation, credential storage options, and a committed vulnerability-disclosure policy.

The most important risks are:

1. **High: Backend identity trust boundary can be spoofed if the private FastAPI service is reachable.** The backend accepts `x-auto-ontology-user-id` directly and states that direct callers must not reach it; this must be enforced by network policy and proxy controls.
2. **High: SQL/data-source credential material may be serialized into URLs and logs or expanded across multiple storage paths.** Connection builders place passwords/tokens/private-key material in connection strings, increasing exposure risk through process arguments, exceptions, metrics, and debugging logs.
3. **Medium: Docker Compose exposes PostgreSQL, pgAdmin, backend, ingestion, and frontend ports with host defaults and placeholder credentials.** Deployment must bind internal services privately and rotate all defaults.
4. **Medium: Seeded bootstrap credentials are deliberately password-reset on every frontend start.** This is operationally convenient but creates availability and policy risk if the environment value is weak, shared, or unexpectedly changed.
5. **Medium: Repository security automation visibility could not be confirmed through the available GitHub API.** Branch protection, Actions permissions, and Dependabot alerts need an account/repository setting review.
6. **Medium: CI uses mutable major-version action tags and many container `latest`/release tags.** Pinning actions and images by commit SHA/digest will reduce supply-chain risk.

## Scope and Method

### Reviewed

- Repository metadata and public visibility
- Repository language composition and inventory
- Root and deployment configuration
- Authentication and role enforcement
- Internal identity forwarding
- Secret examples and Helm/Docker configuration
- Container Dockerfiles and runtime users
- GitHub Actions workflow patterns
- Dependency manifests and lockfiles
- Security reporting policy

### Not fully validated

The audit could not dynamically confirm:

- Actual GitHub branch protection or required reviews
- Dependabot alerts and secret-scanning status
- Workflow permissions and approved actions
- Runtime network exposure of deployed services
- Live database roles and privileges
- Vulnerabilities in transitive dependencies
- Whether secrets have previously been committed
- Whether TLS is terminated and enforced in all deployments

## Findings

### AU-001 — High: FastAPI trusts a caller-controlled internal identity header

**Location:** `auto_ontology/server/identity.py:17-35`

**Evidence:**

```python
INTERNAL_USER_HEADER = "x-auto-ontology-user-id"
user_id = (request.headers.get(INTERNAL_USER_HEADER) or "").strip()
```

The backend accepts the header as the identity when `required=True` or uses it without independently authenticating the caller. The module explicitly states that FastAPI must not be publicly reachable because the header is unauthenticated.

**Risk:** If the backend port is reachable directly, by a compromised frontend pod, by SSRF, or through a misconfigured service/ingress, an attacker or compromised workload can impersonate an arbitrary user ID and reach routes that persist or read user-owned data.

**Recommendation:**

- Bind backend and ingestion services only to cluster/host networks that need them.
- Add authentication or cryptographically verifiable service identity at the gateway-to-backend boundary, such as mutually authenticated TLS or a short-lived signed internal token.
- Strip the internal header at all ingress and proxy boundaries, then set it only in the trusted gateway.
- Add a backend allowlist for the gateway's source identity/IP rather than relying on documentation.
- Prefer a service-account audience claim plus user ID claim over an unauthenticated user-ID header.
- Add tests proving direct header spoofing is rejected where the service is reachable.

---

### AU-002 — High: Credentials and key material are passed through connection strings

**Location:** `auto_ontology/connectors/connection_string_factory.py:53-277`

**Evidence:**

The factory builds URLs containing passwords, access tokens, private keys, passphrases, truststore passwords, Vault-adjacent values, and BigQuery credentials. Examples include:

- PostgreSQL/MySQL password in a URI
- Databricks token in a URI
- Snowflake password or private key in a URI
- Kyuubi password/token/truststore material in a URI
- ClickHouse and HeavyDB credentials in URLs
- Base64-encoded BigQuery JSON key in the query string

**Risk:** Connection strings are attractive secret-bearing values that can leak through process listings, SQLAlchemy URLs, exception messages, audit logs, telemetry, OpenAPI traces, crash reports, or copied configuration.

**Recommendation:**

- Keep structured credential objects in memory and pass them directly to each connector where the SDK supports it.
- Never emit unredacted connection strings in logs or exceptions.
- Redact credentials at every known URL/component in logging and error middleware.
- Prefer Vault or workload identity for database credentials.
- Verify that the BigQuery credential, Snowflake private key, and Kyuubi truststore are never logged or returned by API responses.
- Avoid URL query parameters for secrets; use SDK-native credential fields or secret references.
- Add a central secret-scrubbing function and test it against every connector URL shape.

---

### AU-003 — Medium: Docker Compose has broad host exposure and mutable administrative services

**Location:** `docker-compose.yml:5-175`

**Evidence:**

- PostgreSQL host mapping: `${POSTGRES_PORT}:5432`
- pgAdmin exposed on `0.0.0.0:5050:80`
- Backend exposed on `3001:3001`
- Ingestion exposed on `3002:3002`
- Frontend exposed on `3000:3000`
- pgAdmin uses `dpage/pgadmin4:latest`
- Default/example admin password is committed in `.env.example`
- PostgreSQL, pgAdmin, backend, ingestion, and migration services share an environment file

**Risk:** Local defaults can accidentally become internet-facing deployments, expose database administration, and provide an easy credential-guessing target. `latest` tags permit unreviewed supply-chain changes.

**Recommendation:**

- Do not publish PostgreSQL or pgAdmin in production Compose deployments.
- Bind pgAdmin only to localhost or remove it from the default stack.
- Add a loopback-only binding for local-only services, for example `127.0.0.1:3000:3000`.
- Remove or override the example credentials before deployment.
- Pin pgAdmin and all pgVector/base image tags.
- Split environment files by workload and least privilege.
- Add compose profile support for pgAdmin and mark it explicitly development-only.

---

### AU-004 — Medium: Bootstrap admin password is reasserted and environment-provisioned

**Location:** `.env.example:83-86`, `frontend/auth/seed-admin.ts:26-84`, `helm/auto-ontology/templates/secret.yaml:62-66`

**Evidence:**

- `.env.example` contains a readable example password and a readable auth secret.
- On startup, the frontend hashes and resets the configured bootstrap password when the account exists.
- Helm requires admin credentials but stores them in a Kubernetes Secret as `stringData` in a rendered chart.
- Helm defaults `bundledSecret.enabled=true` for convenient local/minikube use.

**Risk:** Weak or reused bootstrap credentials can lead to persistent administrative takeover. Reapplying an old password on restart may undermine rotation and incident recovery. Bundled secrets can be stored in GitOps state, Helm values, and release artifacts.

**Recommendation:**

- Replace example credential values with placeholders and verify no real credentials are supplied in Git.
- Require secret strength checks and refuse known weak passwords.
- Seed the admin only once or provide a separate explicit password-reset mechanism.
- Audit password resets in logs and require operator approval where feasible.
- Prefer External Secrets or a secret manager for production.
- Ensure Helm release history and generated manifests are protected and excluded from logs.
- Document secret rotation and invalidation of existing sessions.

---

### AU-005 — Medium: Internal backend routes rely on process layout rather than backend authorization

**Location:** `auto_ontology/server/identity.py`, API route implementations, Next.js route wrappers

**Evidence:**

The Next.js layer has `withPermission` and resolves browser/session/API/OAuth/SSO credentials, but the private FastAPI service trusts an identity header supplied by the gateway and exposes direct routes.

**Risk:** Authorization enforced only at the frontend gateway can be bypassed if backend network boundaries are weak or a route forwards requests without preserving gateway policy.

**Recommendation:**

- Define and enforce backend authorization independently for sensitive operations.
- Enforce destination allowlists and authenticated service-to-service calls.
- Test direct backend access from a non-gateway pod.
- Restrict backend ingress with Kubernetes NetworkPolicies or equivalent service mesh policy.
- Consider separate ingress classes or internal-only Services for backend and ingestion APIs.

---

### AU-006 — Medium: Dynamic OAuth client registration is enabled unauthenticated

**Location:** `frontend/auth/auth.ts:229-242`

**Evidence:**

The MCP plugin enables dynamic client registration and unauthenticated client registration. Redirect URI filtering is applied before registration, and native application callbacks are selected by a before hook.

**Risk:** Unrestricted registration can permit OAuth client spam and resource exhaustion, though it does not by itself grant a user account or bypass consent. HTTP redirect URIs are filtered to URL parsing only and should receive stricter origin-policy controls.

**Recommendation:**

- Restrict dynamic registration to loopback/native/publicly known callback classes where practical.
- Add registration throttling keyed by IP and/or network policy.
- Remove unauthenticated registration if MCP clients are provisioned centrally.
- Verify that consent is always required for new grants and that scope escalation is prevented.
- Monitor client registrations and revoke stale/unused clients.
- Explicitly reject private-network, metadata, and credential schemes outside approved native/loopback patterns.

---

### AU-007 — Medium: Trusted-origin and redirect validation may be too permissive for deployment

**Location:** `frontend/auth/auth.ts:65-78`, `frontend/auth/auth.ts:105-119`

**Evidence:**

Trusted origins include `APP_URL`, Cursor's custom scheme, localhost callback ports, and the Cursor HTTPS origin. Dynamic OAuth registration accepts HTTP redirect URIs and does not appear to require HTTPS except through URL parsing.

**Risk:** Misconfigured `APP_URL`, insecure callback acceptance, or an overly broad origin list can enable session confusion or credential redirection in a public deployment.

**Recommendation:**

- At runtime, require `APP_URL` to use HTTPS outside local development.
- Remove development origins unless explicitly set for development mode.
- Require loopback HTTP or a validated native scheme for MCP; reject arbitrary HTTP redirect URIs.
- Pin redirect URIs by registered client in production rather than accepting any valid HTTP URL.
- Add tests for subdomain lookalikes, credentials in URLs, and custom schemes.

---

### AU-008 — Medium: CI/CD supply-chain controls are partially pinned

**Location:** `.github/workflows/*.yml`, Dockerfiles

**Evidence:**

- GitHub Actions use major tags such as `actions/checkout@v5`, `docker/build-push-action@v7`, and `astral-sh/setup-uv@v7`.
- Docker Compose and Helm use `latest` or mutable tags for pgAdmin and configured images.
- Helm image values are tag-based unless operators explicitly set a digest.
- CI uses a secret to log in to NVCR for builds and forks are explicitly allowed to proceed without it.
- Docker build cache is exported in CI.

**Risk:** Mutable action, base, and application tags weaken provenance and permit unexpected code or vulnerability changes.

**Recommendation:**

- Pin third-party GitHub Actions to full commit SHAs and document update procedures.
- Pin Helm/Docker runtime base images and application images by digest where available.
- Replace pgAdmin `latest` with an exact supported tag.
- Add image vulnerability scanning and SBOM generation.
- Sign release images and verify signatures/digests in deployment.
- Enable least-privilege `permissions:` blocks on every workflow.
- Disable cache export for untrusted/fork pull-request contexts or isolate secrets.
- Restrict release workflows to protected tags/environments and use OIDC rather than long-lived credentials where possible.

---

### AU-009 — Medium: Python linting does not include broad security rule families

**Location:** `pyproject.toml:106-121`

**Evidence:**

Ruff is configured to select only `E4`, `E7`, `E9`, and `F`. This prevents common checks that may catch unsafe subprocess use, broad exception anti-patterns, or other security-adjacent issues.

**Risk:** Static security patterns are less likely to be caught before review or deployment.

**Recommendation:**

- Enable a curated security lint set such as Bandit/SAST rules in CI.
- Incrementally enable Ruff security families and triage intentional patterns.
- Add Semgrep or CodeQL for Python and TypeScript security analysis.
- Run dependency and secret scanners on pull requests and default branches.

---

### AU-010 — Medium: Repository security settings are not verifiable from the audit API

**Location:** Repository settings, branch protection, Actions, and dependency alerts

**Evidence:**

The public repository metadata indicates public visibility, an Apache-2.0 license, issues disabled, wiki enabled, projects enabled, discussions disabled, and a fork relationship. The available API could not confirm:

- Branch protection or required status checks on `main`/`audit`
- Dependabot alerts or automated security updates
- Secret scanning and push protection
- GitHub Actions default permissions
- Required code-owner reviews

**Risk:** A public, fork-derived repository may accept changes without sufficient review or security automation.

**Recommendation:**

- Protect `main` and any release branches.
- Require pull-request review from code owners.
- Require CI, security, and migration checks.
- Disable direct pushes where possible.
- Enable secret scanning with push protection.
- Enable Dependabot alerts and automated security updates.
- Set Actions workflow permissions to read-only by default and grant write permissions per job.
- Restrict which actions can run and require approval for fork workflows where appropriate.

## Positive Controls Observed

- Containers run as dedicated non-root users (`auto_ontology` and `nextjs`).
- The FastAPI Dockerfile uses a multi-stage build and an explicit entrypoint dispatcher.
- The frontend uses Next.js standalone output and excludes runtime build dependencies.
- Explicit route wrappers distinguish public and permission-gated API handlers.
- Self-service sign-up is disabled; account creation is controlled through bootstrap/invite/SSO.
- API-key plugin stores a prefix rather than exposing a full token and supports expiry/revocation.
- API-token verification is kept separate from browser sessions and OAuth tokens.
- OAuth opaque tokens are treated as revocable rather than distributed JWT credentials.
- Bootstrap admin protection prevents removal or demotion of the last exact admin in authorization hooks.
- Database migrations are separated into dedicated jobs or init containers.
- `pyproject.toml` constrains vulnerable transitive packages (`pyjwt` and `urllib3`) at the resolver level.
- CI tests a Postgres/pgvector environment and explicitly fails if fixture-backed tests skip unexpectedly.
- A detailed security policy and vulnerability reporting channel are present.
- `.gitignore` excludes common secret-bearing files, environment files, and key material.
- The project documents the backend's requirement not to expose the identity-header trust boundary publicly.
- Vault is supported for source-database credential storage.

## Remediation Priority

| Priority | Finding | Recommended target |
|---|---|---|
| P0 | AU-001 | Before production deployment |
| P0 | AU-002 | Before storing or forwarding any production credentials |
| P1 | AU-003 | Before exposing the stack beyond localhost/internal networks |
| P1 | AU-004 | Before first production bootstrap |
| P1 | AU-005 | Before multi-tenant or user-owned data deployment |
| P1 | AU-006 | Before enabling public MCP registration |
| P1 | AU-008 | During release hardening |
| P1 | AU-010 | Immediately in repository settings |
| P2 | AU-007 | Before public HTTPS launch |
| P2 | AU-009 | During CI hardening |

## Verification Checklist

- [ ] Confirm `main` and `audit` branch protection in repository settings.
- [ ] Confirm required review and status checks.
- [ ] Confirm secret scanning, push protection, Dependabot alerts, and security updates.
- [ ] Confirm Actions permissions are least-privilege.
- [ ] Run `git grep`/secret scanning over full history, not just the current tree.
- [ ] Run Trivy or Grype over backend, frontend, MCP, and migration images.
- [ ] Run a Python SBOM/dependency scan and frontend pnpm audit.
- [ ] Scan IaC with Checkov or KICS.
- [ ] Add Kubernetes NetworkPolicies for backend, ingestion, PostgreSQL, and MCP.
- [ ] Verify ingress rejects direct `x-auto-ontology-user-id` headers.
- [ ] Verify TLS and origin configuration at the public app URL.
- [ ] Verify pgAdmin, PostgreSQL, backend, and ingestion are not internet-exposed.
- [ ] Verify credential redaction in application, database, LLM, and MCP logs.
- [ ] Verify source database accounts are read-only where ingestion only reads.
- [ ] Verify SQL execution is limited to approved read operations or correctly scoped write permissions.
- [ ] Test dynamic OAuth/DCR abuse cases and client revocation.
- [ ] Test last-admin and role-change invariants.
- [ ] Test stale session/API-token/OAuth-token revocation behavior.
- [ ] Test backup, restore, and secret rotation procedures.

## Suggested Security Automation

```yaml
permissions:
  contents: read

# Suggested checks to add to pull-request workflows:
# - Dependency review
# - Secret scanning/push protection
# - CodeQL or Semgrep
# - Container/image vulnerability scan
# - SBOM generation and attestation
# - Helm template lint and Kubernetes manifest policy checks
# - Python and Node lockfile auditing
# - Action SHA and base-image digest verification
```

## Limitations

- Findings are based on repository metadata and GitHub-visible source at the audit baseline.
- Some files and settings may differ in live deployments that are not represented in Git.
- No live credentials, production endpoints, cluster configuration, or runtime logs were supplied or accessed.
- Package CVE status may change after the audit date; rerun dependency scanners before release.
- This report does not assert that a finding is exploitable without confirming the deployed network and authentication topology.

## Conclusion

The project demonstrates mature application security concepts, particularly around role models, route guards, container separation, migrations, and credential storage options. The highest-priority work is to make the internal identity boundary cryptographically authenticated, prevent credential-bearing connection strings from leaking, and ensure repository/deployment settings enforce the controls described in code.
