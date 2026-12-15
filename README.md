# Security Automation Engineer — Take-Home Assignment

> **Candidate solution:** start with the one-page [executive summary](docs/executive-summary.md). Design notes and run instructions are in [Solution notes](#solution-notes) at the end of this file. The assignment brief below is unchanged.

Welcome. This assignment is designed to reflect the real work of a Lead Security Automation Engineer: extending an existing service, identifying and assessing security risks, remediating them with code, and deploying it securely. There are no trick questions — we are evaluating your depth of knowledge, your judgment under constraints, and your ability to communicate risk.

**Estimated time: 4–6 hours.** We respect your time. If you find yourself going significantly over, scope down rather than rushing.

---

## Background

**VulnTracker** is a two-service system for managing vulnerability scan results:

- **`app/`** — Python/FastAPI REST API. Security teams use it to log findings, track remediation, and share reports with stakeholders.
- **`notify/`** — Node.js/Express notification service. Intended to dispatch webhook events to registered endpoints when scan records are created or updated.

Both services are working but imperfect internal prototypes. Neither has gone through a formal security review. The Python API calls the notification service in the background whenever a scan is created or updated — start both services to see the full flow.

---

## Getting Started

**Create your own repository for this assignment.** Do not fork — your solution must be in a fresh repo. You may use the starter code as a base, but your work must be in your own repo.

```bash
# 1. Clone the assignment repo locally
git clone https://github.com/cloudtriquetra/asa-assignment.git
cd asa-assignment

# 2. Point it at your own new GitHub repo (create one first at github.com)
git remote set-url origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

From here, work on your own repo and share its URL when you submit.

**Requirements:** Python 3.11 (exactly — see CI), Node.js 20+, Docker

**Python API (`app/`)**

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

The API must be started from inside the `app/` directory — the modules use bare imports and won't resolve from the repo root:

```bash
cd app
uvicorn main:app --reload
```

Available at `http://localhost:8000`. Interactive docs at `http://localhost:8000/docs`.

Run the Python test suite from the **repo root**:

```bash
pytest tests/ -v
```

**Notification Service (`notify/`)**

```bash
cd notify
npm install
npm start
```

Available at `http://localhost:3001`.

Run the Node.js test suite (stop the notify service first if it is running — the test suite starts its own server on the same port):

```bash
cd notify
npm test
```

---

## Your Tasks

### Task 1 — Extend the App _(~1–1.5 hrs)_

Implement the **"Shared Report Link"** feature:

> As a VulnTracker user, I want to share a specific scan result with an external stakeholder (e.g. a customer or auditor) via a unique link. The link must expire after **24 hours** and must support **optional password protection**.

Add the following endpoints to the app:

| Method | Path                     | Auth          | Description                                                                                                              |
| ------ | ------------------------ | ------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `POST` | `/scans/{scan_id}/share` | Bearer token  | Generate a share token for a scan. Accepts optional `password` in the request body. Returns `{ "share_url": "..." }`     |
| `GET`  | `/share/{token}`         | None (public) | Return the scan data if the token is valid and not expired. If password-protected, require a `password` query parameter. |

Implementation choices are yours. We will read and evaluate the code you write here — including the security properties of your implementation. For the `share_url` value, use the incoming request's host, or hard-code `http://localhost:8000` for the prototype — document whichever you choose.

---

### Task 2 — Security Analysis _(~1.5 hrs)_

#### 2a. Run the required scans

You must run **all four** of the following scan categories. Select an appropriate open-source or free-tier tool for each — your tool choices are part of the evaluation.

| Scan type                                      | What it covers                                                                         |
| ---------------------------------------------- | -------------------------------------------------------------------------------------- |
| **Static Application Security Testing (SAST)** | Source code — identify insecure coding patterns, injection risks, hardcoded secrets    |
| **Dependency / SCA vulnerability scan**        | Third-party packages — known CVEs in pinned dependencies                               |
| **Container image scan**                       | The Docker image you build — OS packages, installed libraries, misconfigurations       |
| **Infrastructure-as-Code (IaC) security scan** | Your Helm chart or Terraform — misconfigurations, insecure defaults, policy violations. Complete Task 4 first, then run this scan. |

Save the raw JSON output of each tool to the `reports/` directory, named clearly by scan type:

```
reports/
├── sast.<tool>.json
├── sca.<tool>.json
├── container.<tool>.json
└── iac.<tool>.json
```

#### 2b. Prioritised findings

Write a `docs/findings.md` with a table of security findings, sourced from your scans and your own manual review. For each finding:

- Tool and scan type that detected it (or "manual")
- Severity (your assessment — justify it)
- Business impact in the context of _this specific application_
- Whether it is in the starter code or in your new feature

**Do not copy-paste tool output.** We are evaluating your ability to interpret findings and apply business context to prioritisation — not your ability to run a command.

---

### Task 3 — Remediate _(~1 hr)_

- Fix **at least 3 critical or high severity findings** in code. Show the changes clearly (they will be visible in your git diff / PR).
- At least one fix must be in the code you wrote in Task 1.
- For findings you do not fix, document why in `docs/remediation-plan.md`: what is the residual risk, what effort would remediation require, and what compensating controls (if any) exist?

---

### Task 4 — Containerisation and Deployment Artifacts _(~30–45 min)_

#### Dockerfile (mandatory)

Write a production-grade `Dockerfile` for the **Python FastAPI service** (`app/`). It must:

- Use a minimal, pinned base image
- Run as a non-root user
- Include a `HEALTHCHECK`
- Not embed secrets or credentials

The container image must build successfully and the app must be reachable via `docker run`. Include build and run instructions in your README.

#### Infrastructure

Add either a `terraform/` or `helm/` directory (your choice) that could deploy this service to a Kubernetes cluster or cloud environment. Your deployment must:

- Source secrets from a secrets manager (not hardcoded in manifests or env vars)
- Restrict network ingress to only what is required
- Define resource limits and security contexts

---

### Task 5 — Executive Summary _(~30 min)_

Write `docs/executive-summary.md` as if you are presenting to a CISO who has 5 minutes.

Cover:

1. The overall security posture of the application before and after your work
2. The top 3 residual risks and the reason they were not fully remediated
3. Your recommended next steps if this were a real production service

No jargon. No tool names in the first paragraph. Your audience cares about business risk, not CVE numbers.

---

## Submission

Push your completed solution to your own GitHub repository and share the URL with us. Your repository must contain:

```
/
├── app/                        # extended Python API code
├── notify/                     # Node.js notification service (no changes required)
├── Dockerfile                  # mandatory (may cover one or both services)
├── reports/
│   ├── sast.<tool>.json
│   ├── sca.<tool>.json
│   ├── container.<tool>.json
│   └── iac.<tool>.json
├── terraform/  OR  helm/
├── docs/
│   ├── findings.md
│   ├── remediation-plan.md
│   └── executive-summary.md
├── tests/                      # updated if you added Python tests
└── README.md                   # update with Docker build/run instructions
```

CI must pass (green) on your repo before submission.

---

## What We Are Looking For

We are not grading on volume. We are grading on judgment.

- **Security depth**: Did you find the real issues? Did you prioritise them correctly for this application?
- **Implementation security**: Does your new feature introduce, or avoid, new vulnerabilities?
- **Remediation quality**: Are your fixes correct and complete? Are your deferral reasons honest?
- **Deployment security**: Does your container and infrastructure configuration reflect real-world security practices?
- **Communication**: Would a non-technical executive understand your summary?

Good luck. If anything in the brief is ambiguous, document your assumption and proceed.

---

## Solution notes

### Shared report links (Task 1)

| Method | Path | Auth | Behaviour |
| ------ | ---- | ---- | --------- |
| `POST` | `/scans/{scan_id}/share` | Bearer token, scan owner only | Optional body `{"password": "..."}` (8–72 characters). Returns `{"share_url": "..."}`. Another user's scan returns 404, so scan ids are not confirmed. |
| `GET` | `/share/{token}` | None (public) | Returns the scan without internal ids or owner. For a protected link, send the password in the `X-Share-Password` header (preferred) or as `?password=...`. Unknown, expired, deleted and locked links all return 404. |

Design choices:

- **`share_url` host:** built from the `PUBLIC_BASE_URL` environment variable (default `http://localhost:8000`). It is never taken from the request's `Host` header, because the caller controls that header.
- **Token:** 256 random bits from `secrets.token_urlsafe(32)`. Only its SHA-256 hash is stored, so a database leak does not expose live links. It is not a JWT, so it cannot be forged with the app's signing key.
- **Expiry:** 24 hours (`SHARE_LINK_TTL_HOURS`), checked on every request.
- **Password:** optional, stored only as a bcrypt hash and never logged. After 5 wrong passwords (`SHARE_LINK_MAX_PASSWORD_ATTEMPTS`) the link stops working; opening it with the right password does not use up attempts.
- **Scan deletion:** deleting a scan deletes its links. SQLite reuses freed ids, so a leftover link could otherwise open a different, newer scan.
- **Caching and referrers:** shared data is sent with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
- **Logs:** the access log shows every share link as `/share/[redacted]`, so neither tokens nor `?password=` values reach the logs.
- **Tests:** nine tests in `tests/test_api.py` cover the points above.

The Task 2 review found two weaknesses in the first version of this feature (F-10 and F-11 in [`docs/findings.md`](docs/findings.md)). Both are fixed:

- **Password guessing is limited:** 5 wrong passwords lock the link. Each attempt is reserved with a single database update before the bcrypt check, so parallel requests cannot get around the limit.
- **The password no longer has to travel in the URL:** the `X-Share-Password` header keeps it out of server logs and browser history. `?password=` still works, as the brief requires, and the access log redacts it together with the token.

### Run with Docker (Task 4)

The `Dockerfile` packages the Python API (`app/`).

```bash
docker build -t vulntracker-api .
docker volume create vulntracker-data

# JWT signing key: a file outside the image and the repository, readable by the container user (UID 10001)
python3 -c "import secrets; print(secrets.token_urlsafe(48))" > "$HOME/vulntracker-jwt.key"
chmod 0444 "$HOME/vulntracker-jwt.key"

docker run -d --name vulntracker -p 8000:8000 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v vulntracker-data:/data \
  -v "$HOME/vulntracker-jwt.key:/run/secrets/jwt-secret-key:ro" \
  -e JWT_SECRET_KEY_FILE=/run/secrets/jwt-secret-key \
  -e PUBLIC_BASE_URL=http://localhost:8000 \
  vulntracker-api
curl http://localhost:8000/health
docker inspect --format '{{.State.Health.Status}}' vulntracker   # "healthy" after about 15 seconds
```

| Requirement | How the image meets it |
| ----------- | ---------------------- |
| Minimal, pinned base image | `python:3.11.18-slim-trixie` pinned by digest, plus the Debian security updates released since that image was built. A two-stage build keeps installation tooling and the pip cache out of the final image, and pip, setuptools and wheel are removed from it. |
| Non-root user | Runs as UID/GID 10001 with no login shell. The application code is owned by root and read-only to that user. |
| `HEALTHCHECK` | Calls `/health` every 15 seconds with Python's standard library (the slim image has no `curl`). |
| No secrets | Nothing secret in the Dockerfile, the build arguments or the code. The JWT signing key is mounted at run time, and the app refuses to start without one. `.dockerignore` is an allow-list: only `app/` and `requirements.txt` reach the build. |

Runtime settings are environment variables:

| Variable | Purpose |
| -------- | ------- |
| `JWT_SECRET_KEY_FILE` | Path to a file holding the JWT signing key (at least 32 bytes). Required; for local development `JWT_SECRET_KEY` with the key itself also works. There is no default: the app refuses to start without a key. |
| `DATABASE_URL` | Database connection. Image default `sqlite:////data/vulntracker.db`. |
| `PUBLIC_BASE_URL` | Base of the share links the API returns. |
| `NOTIFY_SERVICE_URL` | Address of the notification service. |
| `CORS_ALLOWED_ORIGINS` | Comma-separated browser origins allowed to call the API. Empty by default, which means no cross-origin access. |

The command above also runs the container with a read-only root filesystem and no Linux capabilities.

CI proves the image on every push (`docker` job in `.github/workflows/ci.yml`): it builds the image, runs it exactly as above, waits for the `HEALTHCHECK` to report healthy, checks that the process runs as UID 10001 and opens real share links, with and without a password, through the container. It also checks that a forged unsigned token is refused without revealing the key, and that no password or share token appears in the container log.

### Deploy with Helm (Task 4)

The chart in `helm/vulntracker` deploys the API to Kubernetes.

Prerequisites in the cluster:

- [External Secrets Operator](https://external-secrets.io) with a `ClusterSecretStore` (default name `platform-secrets`) connected to the secrets manager (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault, ...). The secret `vulntracker/api` must contain the property `jwt_secret_key`.
- A [Gateway API](https://gateway-api.sigs.k8s.io) implementation with an HTTPS listener (default: `public-gateway` in namespace `gateway-system`).
- A CNI that enforces `NetworkPolicy`, for example Calico or Cilium.
- The image pushed to a registry and referenced by digest.

```bash
helm upgrade --install vulntracker helm/vulntracker \
  --namespace vulntracker --create-namespace \
  --set image.repository=ghcr.io/<owner>/vulntracker-api \
  --set image.digest=sha256:<digest> \
  --set publicBaseUrl=https://vulntracker.example.com \
  --set route.hostname=vulntracker.example.com
```

| Requirement | How the chart meets it |
| ----------- | ---------------------- |
| Secrets from a secrets manager | An `ExternalSecret` pulls the JWT signing key from the secrets manager. It is mounted as a read-only file (`/var/run/secrets/vulntracker/jwt-secret-key`, mode 0440) and never appears in `values.yaml`, in a manifest or in an environment variable. |
| Restricted network access | A `NetworkPolicy` denies all traffic except ingress from the Gateway namespace on port 8000 and egress to cluster DNS (plus the notify service when `notify.enabled=true`), so the cloud metadata endpoint and the internet are unreachable. The `HTTPRoute` exposes only `/auth`, `/scans` and `/share`; `/docs` and `/openapi.json` stay private. |
| Resource limits | CPU, memory and ephemeral-storage requests and limits. |
| Security contexts | Non-root UID/GID 10001, read-only root filesystem, no privilege escalation, all capabilities dropped, seccomp `RuntimeDefault`, no service-account token. |

Other choices:

- The chart refuses to render unless `image.digest` is a `sha256:` digest, so a mutable tag can never be deployed.
- One replica with the `Recreate` strategy and a `ReadWriteOnce` volume, because SQLite allows only one writer. Production should move to PostgreSQL before scaling out.
- `/tmp` is a small in-memory volume so the root filesystem can stay read-only.
- CI (`helm` job) runs `helm lint --strict`, checks that a missing digest is rejected, renders the chart and validates every manifest, including the `ExternalSecret` and `HTTPRoute` custom resources, with `kubeconform -strict`.

> The application reads the key from this file at start-up and refuses to start without it, so a missing secret stops the pod instead of letting it run with a weak key.

### Running the tests

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

Test-only packages live in `requirements-dev.txt`, so they are not installed in the production image. The tests give the app a random signing key themselves.

### Security findings, fixes and summary (Tasks 2, 3 and 5)

- [`docs/executive-summary.md`](docs/executive-summary.md): one page for leadership: the security posture before and after, the three largest remaining risks and the recommended next steps.
- [`docs/findings.md`](docs/findings.md): the 20 findings, how each one was rated and its current status.
- [`docs/remediation-plan.md`](docs/remediation-plan.md): what was not fixed, why, the remaining risk and the controls that limit it.
- [`reports/`](reports/): raw scan output before the fixes. [`reports/final/`](reports/final/): the same scans after them.
- Each fix has a regression test in `tests/test_api.py`. The tests were committed before the fixes and marked as expected failures, so the CI history shows each one failing on the old code and passing once its fix landed.
