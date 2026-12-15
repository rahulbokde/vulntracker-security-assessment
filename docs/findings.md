# Security findings

Baseline review of VulnTracker before any fixes, at commit `00948a8`: the Python API (`app/`), the notification service (`notify/`), the `Dockerfile` and the Helm chart (`helm/vulntracker`). The raw JSON from each scan is in [`reports/`](../reports/), and the same scans after the Task 3 fixes are in [`reports/final/`](../reports/final/). The Status column gives the commit that fixed each finding; anything not fully fixed is explained in [`remediation-plan.md`](remediation-plan.md).

## Scans and tools

| Scan | Tool | Why this tool | Raw output |
| ---- | ---- | ------------- | ---------- |
| SAST | Semgrep 1.189.0 with `p/python`, `p/javascript`, `p/secrets` | One engine covers both services (Python and Node.js), with community rules for injection, JWT misuse and secrets | [`sast.semgrep.json`](../reports/sast.semgrep.json) |
| SCA | pip-audit 2.10.1 | Resolves the full dependency tree, so it also checks transitive packages (`starlette`, `anyio`, `ecdsa`) that `requirements.txt` does not list | [`sca.pip-audit.json`](../reports/sca.pip-audit.json) |
| SCA | npm audit | Audits `notify/package-lock.json`, the exact tree the Node service installs | [`sca.npm-audit.json`](../reports/sca.npm-audit.json) |
| Container | Trivy 0.77.0 | Covers OS packages, Python packages, secrets and image configuration of the built image in one pass | [`container.trivy.json`](../reports/container.trivy.json) |
| IaC | Checkov 3.4.15 | Broad Kubernetes and Dockerfile policy set, run on the output of `helm template`, which is what would actually be applied | [`iac.checkov.json`](../reports/iac.checkov.json) |

All five run in CI on every push (`.github/workflows/ci.yml`). pip-audit does not report severity, so the CI gate looks up the GitHub advisory rating of each result in OSV.

The manual review covered every source file and the request flow from registration and login to data access. Where a finding depends on library behaviour, I checked the library's source (F-01). The CI container smoke test provided real application logs (F-05, F-11).

## How severity is rated

Ratings are for this application, not raw CVSS scores. Two facts drive them:

- **The data is a list of unfixed weaknesses.** A leak gives an attacker a plan of what to attack at each customer.
- **Anyone can register.** "Requires login" is not a real barrier, so anything a logged-in user can reach is treated as reachable from the internet.

| Severity | Meaning in this application |
| -------- | --------------------------- |
| Critical | An outsider can take over accounts or read every customer's data with little effort |
| High | Any user can read other customers' data, or credentials and keys reach people who should not have them |
| Medium | Makes other attacks easier, needs extra conditions, or affects availability |
| Low | Hardening; little direct impact on its own |

## Summary

| Severity | Starter code | Task 1 feature | Task 4 deployment | Total |
| -------- | -----------: | -------------: | ----------------: | ----: |
| Critical | 3 | 0 | 0 | 3 |
| High | 4 | 2 | 0 | 6 |
| Medium | 5 | 0 | 1 | 6 |
| Low | 4 | 0 | 1 | 5 |
| **Total** | **16** | **2** | **2** | **20** |

## Scan results before and after the fixes

| Scan | Before (`reports/`) | After (`reports/final/`) |
| ---- | ------------------- | ------------------------ |
| SAST (Semgrep) | 4 findings: 2 ERROR (F-01, F-03), 2 WARNING (F-05) | 0 |
| SCA, Python (pip-audit) | 40 advisories in 7 packages | 0 |
| SCA, notify (npm audit) | 11: 1 critical, 5 high, 2 moderate, 3 low | 11, unchanged (F-09 is open, see the remediation plan) |
| Container (Trivy) | Debian packages: 56 high. Python packages: 3 critical, 18 high. 28 of the high or critical ones had a fix available | Debian packages: 47 high, none with a fix released yet. Python packages: none. Nothing critical |
| IaC (Checkov) | 0 failed (162 passed) | 0 failed (179 passed) |

CI now fails the build on new Semgrep ERROR findings, on high, critical or unrated Python advisories, on fixable high or critical image vulnerabilities and on any failed Checkov check.

## Findings

| ID | Finding | Where | Found by | Severity and reason | Business impact | Origin | Status |
| -- | ------- | ----- | -------- | ------------------- | --------------- | ------ | ------ |
| F-01 | The JWT `none` algorithm is accepted, and the error response then returns the signing key | `app/auth.py` `decode_token()`; `app/main.py` `global_exception_handler()` | SAST (Semgrep `jwt-python-none-alg`, ERROR) + manual | **Critical.** No account needed: one request with an unsigned token returns the key in the error body (path confirmed in the library source, see notes). With the key anyone can sign a valid token for any user. | Takeover of every account: read, change or delete any customer's findings, and create share links to take data out. | Starter | Fixed (`1dfb0bc`, `ef33bd0`) |
| F-02 | Secrets hard-coded in source and published in a public repository: JWT signing key, database password, a `sk-vt-prod-…` admin key and the notify service key | `app/config.py`; `notify/src/config.js` | Manual (missed by Semgrep `p/secrets` and Trivy's secret scanner) | **Critical.** The JWT key alone lets anyone forge a login without F-01. The values are in the git history and in every image built from this code, so deleting them from the code is not enough; they must be rotated. | Account takeover, and possible access to whatever systems the database and admin credentials open. | Starter | Fixed in code (`1dfb0bc`); keys still to be rotated |
| F-03 | SQL injection in scan search, and search ignores who owns a scan | `app/database.py` `search_scans_by_query()`; `app/main.py` `search_scans()` | SAST (Semgrep `avoid-sqlalchemy-text`, ERROR) + manual | **Critical.** The query is built with an f-string. Since registration is open, any visitor can create an account and read every table, including password hashes. Even a normal search returns other customers' findings. | Disclosure of every customer's unfixed vulnerabilities; possible tampering with records. | Starter | Fixed (`60658bf`) |
| F-04 | Any user can read any scan by its id (broken object-level authorisation) | `app/main.py` `get_scan()` | Manual | **High.** Ids are sequential, so reading everything is a simple loop. Update and delete check the owner; read does not. | Cross-customer disclosure of findings. | Starter | Fixed (`60658bf`) |
| F-05 | Passwords written to the log in plain text on every login attempt | `app/main.py` `login()` | SAST (Semgrep `python-logger-credential-disclosure`, WARNING); seen in the CI container log | **High** (the tool says warning). Logs are shipped to other systems and read by many people, and users reuse passwords elsewhere. | Credential theft from logs; a reportable breach. | Starter | Fixed (`ef33bd0`) |
| F-06 | The notification service has no authentication | `notify/src/index.js` (all routes) | Manual | **High.** Anyone who can reach the service can subscribe to `scan.created` and receive every new finding as it is logged (title, severity, owner), list or delete other webhooks, or send fake events. The code assumes an internal network, but nothing enforces it. | Live feed of new vulnerabilities to an attacker; forged notifications. | Starter (notify) | Open; notify is not deployed |
| F-07 | Server-side request forgery in webhook delivery, and the internal service key is sent to every webhook | `notify/src/dispatcher.js` `dispatch()`; `notify/src/index.js` `/notify` | Manual | **High** (critical on a cloud host). The service posts to any registered URL, follows redirects and returns error messages, so it can be aimed at internal addresses such as the cloud metadata endpoint. Every request carries `X-Service-Key`, so registering one webhook is enough to collect the key. | Theft of cloud credentials and internal data; loss of the service key. | Starter (notify) | Open; notify is not deployed |
| F-08 | Python dependencies with known vulnerabilities (`python-jose`, `ecdsa`, `starlette`, `anyio`, `fastapi`, `python-multipart`, `cryptography`) | `requirements.txt` and its dependency tree | SCA (pip-audit); also in the image (Trivy) | **Medium** (the scanners say critical). Checked one by one, none of the critical or high advisories is reachable in the way this app uses these libraries (see notes). It is not Low because `python-jose` has a critical advisory with no fixed release and pulls in `ecdsa`, which will never be fixed, all on the login path. | Exposure to published weaknesses as soon as the app starts using more of these libraries. | Starter | Fixed (`f27c658`, `a746e7c`) |
| F-09 | Notify dependencies with known vulnerabilities (11: 1 critical, 5 high) in `axios`, `express` and its dependencies | `notify/package.json`, `notify/package-lock.json` | SCA (npm audit) | **Medium.** The denial-of-service advisories in `qs` and `body-parser` are reachable on every request. Most others need settings the service does not use (see notes). | Notifications can be knocked over; easier exploitation of F-07. | Starter (notify) | Open; notify is not deployed |
| F-10 | The share-link password can be guessed without any limit | `app/main.py` `read_shared_scan()` | Manual (review of the Task 1 code) | **High.** The password exists for the case where a link leaks (a forwarded email, a log, browser history). With unlimited attempts a common password falls to a dictionary attack, and each attempt costs a bcrypt check, so guessing also burns server CPU. | A shared finding reaches the wrong person; easy denial of service. | Task 1 feature | Fixed (`e4589ad`) |
| F-11 | The share token and password travel in the URL and are written to access logs | `GET /share/{token}?password=…`; Uvicorn access log | Manual; the CI container log shows the full `/share/<token>` path | **High.** The brief asks for a `password` query parameter. URLs are kept by access logs, proxies and browser history, so anyone who can read those logs holds working links, and passwords, for 24 hours. | Disclosure of shared findings through logs. | Task 1 feature | Fixed (`e4589ad`) |
| F-12 | Error details and stack traces are returned to clients | `app/main.py` `global_exception_handler()`; `notify/src/index.js` error handler | Manual | **Medium** on its own: code paths, library versions and SQL errors make F-03 faster to exploit. It is also the second half of F-01. | Faster, quieter attacks. | Starter | Fixed (`ef33bd0`) |
| F-13 | CORS accepts any origin and allows credentials | `app/main.py` `cors_middleware()` | Manual | **Medium.** Login uses a bearer header, not cookies, so a hostile site cannot ride a user's session today; the policy becomes critical the day cookie sessions are added. | Cross-site data theft if authentication changes. | Starter | Fixed (`ef33bd0`) |
| F-14 | No limit on login attempts, any password accepted (the tests use `"pw"`), and registration reveals which usernames and emails exist | `app/main.py` `login()`, `register()` | Manual | **Medium.** Unlimited online guessing, and a ready list of valid accounts. | Account takeover by guessing. | Starter | Open |
| F-15 | Known CVEs in the base image's OS packages (Debian 13.8: 56 high or critical, 47 with no fix released yet) | `Dockerfile` base image | Container (Trivy) | **Medium.** Most are in tools the API never runs (`util-linux`, `ncurses`, login utilities). The fixable ones that matter are in libraries the process loads (`openssl`, `glibc`, `libzstd`). | Exposure to published OS-level weaknesses. | Task 4 deployment | Partly fixed (`a746e7c`) |
| F-16 | Deactivated users keep access, and tokens cannot be revoked | `app/auth.py` `get_current_user()` (`is_active` is never checked) | Manual | **Low.** Tokens expire after 30 minutes, which limits the window. | Leavers or blocked users keep access for a short time. | Starter | Partly fixed (`1dfb0bc`) |
| F-17 | Packaging tools left in the image (`pip` and `setuptools`, including vendored `wheel` and `jaraco.context` with high advisories) | `Dockerfile` (virtual environment) | Container (Trivy) | **Low.** Not used at runtime, but still vulnerable code shipped to production. | Avoidable attack surface and scanner noise. | Task 4 deployment | Fixed (`a746e7c`) |
| F-18 | The starter CI jobs use movable action tags (`actions/checkout@v4`) instead of commit SHAs | `.github/workflows/ci.yml` (`test`, `test-notify`) | Manual | **Low.** A compromised or re-tagged action would run inside the build. The jobs added in this work are already pinned. | Supply-chain risk in the build pipeline. | Starter | Fixed (`f2de0f1`) |
| F-19 | Notify keeps an unbounded in-memory list of webhooks and retries every delivery | `notify/src/index.js`, `notify/src/dispatcher.js` | Manual | **Low**, and largely covered by F-06. `Object.assign({}, metadata)` was also checked: a `__proto__` key only changes the prototype of that one object, not the global one, so it is not exploitable prototype pollution. | Memory exhaustion and slow notifications. | Starter (notify) | Open; notify is not deployed |
| F-20 | Interactive API documentation is public (`/docs`, `/openapi.json`) | FastAPI defaults in `app/main.py` | Manual | **Low.** It maps the API for an attacker. Already contained in the deployment: the HTTPRoute only routes `/auth`, `/scans` and `/share`. | Easier reconnaissance. | Starter | Open; blocked by the deployment |

## Clean results

- **IaC:** Checkov reported no failed checks (92 Kubernetes checks, 70 Dockerfile checks).
- **Image configuration:** Trivy found no misconfiguration in the built image.
- **Secrets in the image:** Trivy reported none. For the baseline image this was a false negative: it contained `app/config.py` with the keys from F-02. The image built after the fixes holds no secrets.

## What the tools missed

- **Authorisation and business logic:** F-04, F-06, F-10 and F-11 need someone who knows who should see which data.
- **Plain-string secrets:** the values in F-02 have no provider-specific format, so neither Semgrep `p/secrets` nor Trivy flagged them.
- **The F-01 chain:** Semgrep flagged the `none` algorithm but not that the error handler hands the key to the caller.
- **Context:** Semgrep rated F-05 a warning, while the dependency scanners rate many advisories critical or high that this application cannot reach (F-08, F-09). The ratings above correct for both.

## Notes

**F-01: confirmed failure path.** In python-jose 3.3.0, `jws._sig_matches_keys()` calls `jwk.construct(key, "none")` outside its `try` block. `construct()` finds no key class for `none` and raises `JWKError("Unable to find an algorithm for key: %s" % key_data)`, where `key_data` is the signing key. `JWKError` is not a `JWSError`, so neither `jws._verify_signature()` nor `jwt.decode()` catches it, and `decode_token()` only catches `JWTError`. The exception reaches `global_exception_handler()`, which returns `str(exc)` and the traceback in the response body.

**F-08: reachability of the Python advisories.**

- `python-jose`: the JWE decompression issues (CVE-2024-33664, CVE-2024-29370) need `jwe.decrypt`, which the app never calls. The algorithm-confusion issues (CVE-2024-33663, CVE-2026-85394) need an asymmetric or public key, and the app uses a single HMAC secret. CVE-2026-85394 has no fixed release, so the library should be replaced, not upgraded.
- `ecdsa` (CVE-2024-23342, no fix): a timing attack on ECDSA signing; the app never signs with ECDSA. It is only installed because `python-jose` depends on it.
- `anyio` (CVE-2026-63374, rated critical): affects outbound TLS connections to internationalised domain names; the API makes no outbound TLS connections.
- `starlette`, `fastapi`, `python-multipart`: most advisories are in form and multipart parsing, and no endpoint accepts form data. CVE-2026-48710 (the Host header is trusted when rebuilding `request.url`) is the reason share links are built from `PUBLIC_BASE_URL` rather than from the request.
- `cryptography`: the advisories concern certificate validation, PKCS#7 and PKCS#12 parsing, RSA decryption, EC key loading and the bundled OpenSSL. The app only reaches the library through `python-jose`'s HMAC code and will not need it once `python-jose` is replaced.

**F-09: reachability in notify.** The critical `proxy-addr` advisory needs `trust proxy`, which is off. The `express` redirect and XSS advisories need `res.redirect`, which is not used. Most `axios` advisories need a `baseURL`, a proxy or a polluted prototype, none of which this service has; the real request-forgery risk is the service's own design, rated separately as F-07.

## Reproducing the scans

CI runs all five on every push. To run them locally:

```bash
semgrep scan --metrics off --config p/python --config p/javascript --config p/secrets app notify/src
pip-audit --requirement requirements.txt
npm audit --prefix notify
docker build -t vulntracker-api . && trivy image --scanners vuln,secret,misconfig vulntracker-api
helm template vulntracker helm/vulntracker --namespace vulntracker --set image.digest=sha256:<digest> > rendered.yaml
checkov -f rendered.yaml -f Dockerfile
```
