# Remediation plan

Where each finding in [findings.md](findings.md) stands after Task 3, and for everything not fully fixed: the residual risk, the effort to fix it, and what limits the risk until then. The scans after the fixes are in [`reports/final/`](../reports/final/).

## Summary

| Status | Findings |
| ------ | -------- |
| Fixed | F-01, F-03, F-04, F-05, F-08, F-10, F-11, F-12, F-13, F-17, F-18 |
| Fixed in code, one manual step left | F-02: the leaked values still have to be rotated |
| Partly fixed | F-15 (OS packages with no fix released yet), F-16 (tokens cannot be revoked) |
| Open | F-06, F-07, F-09, F-19 (notification service), F-14 (login abuse), F-20 (public API docs, already blocked by the deployment) |

All three critical findings are fixed in code, and so are all four high findings in the API, including the two in the Task 1 feature (F-10, F-11). The two open high findings (F-06, F-07) are in the notification service, which the Helm chart does not deploy.

## Fixed

Each fix has a regression test, committed before the fix and marked as an expected failure. CI shows the tests failing on the old code ([run 15](https://github.com/rahulbokde/vulntracker-security-assessment/actions/runs/49330751362): 16 passed, 11 xfailed) and passing once the fixes were in ([run 21](https://github.com/rahulbokde/vulntracker-security-assessment/actions/runs/49333450224): 16 passed, 11 xpassed). The markers were then removed, so a regression now fails the build.

| ID | Severity | What changed | Commit | Checked by |
| -- | -------- | ------------ | ------ | ---------- |
| F-01 | Critical | python-jose replaced by PyJWT, which accepts exactly one algorithm (HS256) and requires `exp` and `sub`. Error responses no longer contain exception text, so even a library bug cannot return the key. | `1dfb0bc`, `ef33bd0` | `test_unsigned_token_is_rejected_without_leaking_the_key`; CI also sends an unsigned token to the running container |
| F-02 | Critical | No secrets in the code. The signing key is read from the file in `JWT_SECRET_KEY_FILE` (mounted from the secrets manager by the chart) or from `JWT_SECRET_KEY`, must be at least 32 bytes, and has no fallback. The unused database and admin credentials are removed. | `1dfb0bc` | `test_signing_key_must_come_from_a_file_or_the_environment` |
| F-03 | Critical | ORM query with bound parameters, limited to the caller's own scans. `%`, `_` and `\` are matched literally, results are capped at 100 and queries at 100 characters. | `60658bf` | `test_search_cannot_be_injected_and_returns_only_own_scans`; the Semgrep finding is gone |
| F-04 | High | Owner check on `GET /scans/{id}`, as update and delete already had. | `60658bf` | `test_cannot_read_another_users_scan` |
| F-05 | High | Passwords are never logged. A failed login logs only the username, escaped with `%r`. | `ef33bd0` | `test_passwords_are_never_logged`; CI also searches the container log |
| F-08 | Medium | FastAPI upgraded from 0.104.1 to 0.168.0, with Starlette 1.10.0 and AnyIO 4.16.0 pinned; Uvicorn 0.56.0; httpx 0.28.1. python-jose (and with it ecdsa), cryptography and python-multipart removed. | `f27c658`, `a746e7c` | pip-audit: 0 advisories |
| F-10 | High (Task 1) | A protected link locks after 5 wrong passwords. Each attempt is reserved with one conditional update before the bcrypt check, so parallel requests cannot get past the limit. | `e4589ad` | `test_share_link_locks_after_repeated_wrong_passwords` |
| F-11 | High (Task 1) | The password can be sent in an `X-Share-Password` header, and the access log shows every share link as `/share/[redacted]`. | `e4589ad` | Two tests; CI also searches the container log for tokens and passwords |
| F-12 | Medium | Unexpected errors return `{"detail": "Internal server error", "error_id": ...}`; the details are logged on the server under the same id. | `ef33bd0` | `test_unexpected_errors_do_not_reveal_details` |
| F-13 | Medium | Starlette's `CORSMiddleware`, only for origins listed in `CORS_ALLOWED_ORIGINS` (none by default), never with credentials. | `ef33bd0` | `test_cors_does_not_trust_any_origin` |
| F-17 | Low | pip, setuptools and wheel removed from the image. | `a746e7c` | Trivy: no Python package findings |
| F-18 | Low | Every action in CI pinned to a commit SHA, with `persist-credentials: false`. | `f2de0f1` | `.github/workflows/ci.yml` |

The CI gates now block the build on new problems: Semgrep ERROR findings; high, critical or unrated Python advisories; image vulnerabilities rated high or critical that have a fix; any failed Checkov check ([run 24](https://github.com/rahulbokde/vulntracker-security-assessment/actions/runs/49335268905)).

## Not fixed yet

In order of priority.

### 1. F-02, last step: rotate the leaked secrets (critical)

**Residual risk.** Four values were published with the code and stay in the git history: the JWT signing key, a database user and password, an `sk-vt-prod-…` admin API key, and the notify service key, which `notify/src/config.js` still uses. The API no longer contains or accepts a built-in key, but any system still configured with one of these values is exposed. The old JWT key is 32 characters long, so it would pass the new length check if someone entered it as the new key.

**Why it is not done here.** Rotation happens in the systems that own the credentials, not in this repository. Rewriting the git history would not help: the repository is public, so the values must be treated as known.

**Effort.** About half a day: generate new values in the secrets manager (the README shows how to generate a key), revoke the old ones and search the logs for any use of them.

**Compensating controls.** The deployed key comes only from the secrets manager, and there is no default to fall back to.

**Next steps.** Rotate now. Add a secret scanner with custom patterns to CI and to a pre-commit hook (for example gitleaks), since the generic rules in Semgrep and Trivy did not recognise these values. Optionally refuse the known leaked key at start-up by comparing hashes.

### 2. F-06, F-07, F-09, F-19: the notification service (high)

**Residual risk.** If it were deployed as it is, anyone who can reach it could subscribe to the live feed of new findings, register webhooks that point at internal addresses (including the cloud metadata endpoint) and collect the service key that every webhook call carries. Its Express and Axios versions have 11 known advisories, and the list of webhooks can grow without limit.

**Why it is not fixed.** The brief says notify needs no changes, and the fix is a redesign rather than a patch: authentication between the services, control over outgoing requests and a different way to authenticate webhook calls. That needs more time than this exercise allows.

**Effort.** 3 to 5 days:

- authenticate callers (mutual TLS, or a signed token issued to the API) on every route;
- validate webhook URLs: HTTPS only, resolve the host and refuse private, loopback and link-local addresses, no redirects;
- stop sending `X-Service-Key` to webhooks and sign each payload with a per-subscription HMAC secret instead;
- store subscriptions with a limit per owner instead of an unbounded in-memory list;
- upgrade Express and Axios to current releases, retest, then make the npm audit step a blocking gate like pip-audit;
- move `SERVICE_KEY` to the secrets manager and rotate it.

**Compensating controls.**

- The Helm chart does not deploy notify, and the API's NetworkPolicy only allows traffic to it when `notify.enabled=true`, which is off by default.
- When notify is unreachable, the API logs a warning and carries on; nothing is lost.
- The API only sends notify a scan's id, title, severity or status, and the owner's username.

**Next step.** Treat notify as not ready for production and keep `notify.enabled=false` until the work above is done.

### 3. F-14: login guessing, weak passwords, account enumeration (medium)

**Residual risk.** Unlimited password guessing against `/auth/login`, passwords of any length, and a registration endpoint that tells the caller whether a username or email already exists.

**Why it is not fixed.** It needs product decisions (password rules, lockout or throttling, email verification), and the counters need shared storage once the API runs more than one replica. A counter kept in process memory would be easy to get wrong.

**Effort.** 1 to 2 days: a minimum password length (12) and a breached-password check at registration; throttling per account and per client address, with increasing delays, kept in shared storage; the same registration response for new and existing accounts, with confirmation by email.

**Compensating controls.** bcrypt makes each guess cost about a quarter of a second of server time, and tokens expire after 30 minutes. There is no rate limiting today; the quickest improvement is a rate limit on `/auth/` at the Gateway.

### 4. F-15, remaining part: OS packages with no fix released (medium)

**What was fixed.** The image now installs the Debian security updates released after the base image was built, which removed the fixable `glibc`, `openssl` and `libzstd` issues. A CI gate fails the build if a high or critical vulnerability with a fix appears.

**Residual risk.** Trivy still reports 47 high-severity entries: 11 CVEs in Debian packages that have no fixed version yet. None of them is reachable through the API:

- `util-linux` and its libraries (`mount`, `login`, `libblkid1`, `libmount1` and others; CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410): mount helpers and `nsenter`. The API never runs them, and the container has no Linux capabilities, so it cannot mount anything.
- `libacl1` (CVE-2026-54369), `libsystemd0` and `libudev1` (CVE-2026-16742, in `systemd-homed`), `ncurses` (CVE-2025-69720) and `perl-base` (CVE-2026-9538, in Archive::Tar): libraries and tools the API does not use.
- `libsqlite3-0` (CVE-2026-119373, CVE-2026-119374, CVE-2026-119379): the API does use SQLite, but these need the FTS5 full-text module or session changesets, which the API never uses, and users can no longer run SQL of their own now that F-03 is fixed.

**Effort.** Half a day to automate updates: Renovate or Dependabot for the base image digest and the Python pins, and a weekly scheduled CI run so that new fixes arrive without waiting for a code change. One to two days to move to a smaller base image (distroless or Wolfi) that does not contain util-linux, Perl or ncurses at all.

**Compensating controls.** Non-root user, no Linux capabilities, no privilege escalation, read-only root filesystem, seccomp `RuntimeDefault`, and a NetworkPolicy that only lets in traffic from the gateway.

### 5. F-16, remaining part: tokens cannot be revoked (low)

**What was fixed.** Deactivated users are refused straight away.

**Residual risk.** A stolen token stays valid until it expires, at most 30 minutes, even after a password change. There is no logout.

**Effort.** Half a day to a day: a `token_version` column on the user, put in the token and checked on every request, and increased on password change, deactivation and logout.

**Compensating controls.** The short token lifetime.

### 6. F-20: public API documentation (low)

**Residual risk.** None in the Kubernetes deployment: the HTTPRoute only forwards `/auth`, `/scans` and `/share`, so `/docs` and `/openapi.json` cannot be reached from outside. Other ways of running the image, such as the `docker run` example in the README, still expose them.

**Effort.** About an hour: switch the documentation off unless an environment variable turns it on.

## Other residual risks

Not in the findings table, but worth knowing:

- **Share links cannot be revoked early.** If a link leaks, the owner can only wait for the 24 hours to pass or delete the scan. An endpoint that lets the owner revoke a scan's links is about half a day of work.
- **No database migrations.** The new `share_links.failed_attempts` column needs no migration only because the table is new in this release. Later schema changes need a migration tool such as Alembic.
- **One SQLite database.** A single replica on a single volume: no high availability, and backups depend on the volume. Moving to PostgreSQL fixes this and also removes the SQLite library from the image.
