# Changelog

All notable changes to Camazotz are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## mcpnuke Runner Token (2026-12-13)

### Fixed

- **`mcpnuke-runner` starts again with `runner.enabled`.** mcpnuke 6.23 refuses to listen on a non-loopback address without `MCPNUKE_RUNNER_TOKEN`, so the runner pod crash-looped on the next image build. The chart now keeps a token in `camazotz-secrets` as `RUNNER_TOKEN`: `secrets.runnerToken` if set, else the token already in the Secret, else a generated one, so upgrades do not rotate it. The runner reads it as `MCPNUKE_RUNNER_TOKEN`, and the portal sends it as `Authorization: Bearer` on `/scans`. For Compose, `make env` adds a random `RUNNER_TOKEN` to `compose/.env`.

---

## ZITADEL v4 Bootstrap (2026-10-25)

### Fixed

- **`make zitadel-bootstrap` works against ZITADEL v4.** It signed in as the console admin with the password grant, which v4 removed (`unsupported_grant_type`), so no install since v4 could create the gateway's client credentials with it. It now authenticates as a system API user: `make zitadel-keygen` writes a key pair once, ZITADEL gets the public half through `ZITADEL_SYSTEMAPIUSERS` (`zitadel.systemApiUsers` in Helm, `compose/.env` for Compose), and the script signs a five-minute token with the private half. It works on an existing database, so adopting it needs no reinstall.
- **ZITADEL is pinned to `v4.13.1`.** `latest` resolved to whatever each node pulled last: two clusters on the same chart ran v4.13.1 and v4.20.0.

### Known

- The bundled `zitadel-postgres` keeps its data in the container. Restarting that pod erases every ZITADEL user, the gateway's included. Rerun the bootstrap after one.

---

## nullfield Strict Policy Loading (2026-10-25)

### Fixed

- **Sidecar policy uses `onTrip: DENY`.** nullfield now refuses to load a policy that sets a field it does not enforce, and `onTrip: KILL_POD` never killed anything. Left as it was, the next `helm upgrade` would have published a policy the sidecar rejects, and the next pod restart would have fallen back to deny-all. Every nullfield policy in this repo was checked against the new loader.

---

## Identity Dashboard Overhaul (2026-05-21)

### Added

- **Live status panel** — three auto-refreshing stat cards (Provider, Credentials, Real Tokens Minted) that poll `/api/config` every 10 seconds. Provider shows color-coded health (green/yellow/grey), credentials show configured/missing/N/A, and token counter tracks IdP-minted tokens from the observer feed.
- **Token lifecycle test** — one-click "Run Token Lifecycle Test" button executes a full 4-step cycle (mint → introspect → revoke → verify revocation) against the active IdP. Each step shows pass/fail icons with detailed summary including grant type, token ID, and real vs synthetic status.
- **JWT decoder** — inline base64url JWT decoder renders header (purple) and payload (green) with expiry countdown when real tokens are minted during the lifecycle test.
- **Expandable feed rows** — every event in the Live IDP Activity feed is now clickable to expand and inspect the full result payload JSON. JWT tokens are flagged with a badge.
- **DPoP auto-detection badge** — Live Status panel shows a DPoP badge when a real IdP is active, indicating transparent DPoP proof generation is available.

### Changed

- **Replaced static Jinja-rendered status** with JavaScript-driven live polling via `refreshLiveStatus()`, eliminating the need to reload the page to see provider changes.
- **Auto-refresh now updates both** the activity feed and the live status panel simultaneously.
- **IdP switcher and reset** now trigger immediate live status refreshes.

---

## Transparent DPoP Support (2026-05-21)

### Added

- **`brain_gateway/app/identity/dpop.py`** — DPoP proof generator (RFC 9449) using ephemeral EC P-256 key pairs. Generates signed DPoP proof JWTs with `htm`, `htu`, `jti`, `iat`, optional `ath` (access token hash), and optional `nonce` claims.
- **Auto-negotiation in `OidcIdentityProvider`** — 3-step DPoP handshake (no-proof → proof-without-nonce → proof-with-nonce) for `client_credentials_token()`. DPoP requirement is auto-detected and cached. `introspect_token()` and `revoke_token()` include DPoP proofs with `ath` and `nonce` when required.
- **Lazy DPoP loading** — `DPoPContext` is imported lazily via `_ensure_dpop()` to prevent `SIGILL` crashes from the `cryptography` library on ARM Docker containers when DPoP is not in use.
- **`PyJWT[crypto]`** added to `pyproject.toml` dependencies.
- **20 DPoP tests** in `tests/test_dpop_proof.py` covering JWT structure, claims, signature verification, key reuse, `ath`, `nonce`, and OIDC provider integration.

---

## Operationalize IdP Labs (2026-05-21)

### Added

- **OAuth delegation fallback chain** — `oauth_delegation_lab` now tries `token_exchange` → `client_credentials` → synthetic, returning the grant type as `_idp_grant` tag in results.
- **Real token minting in revocation lab** — `revocation_lab` mints real access tokens via `client_credentials_token()` when a live IdP is active. Results include `_idp_minted` and `_idp_token_real` tags.
- **Configurable client_credentials scope** — both labs use `CAMAZOTZ_IDP_CC_SCOPE` env var (default `api`) instead of hardcoded `openid`, fixing Okta compatibility.
- **Identity Dashboard badges** — REAL/SYNTHETIC token badges and grant type badges in the activity feed.
- **Playground search filter** — search/filter input in the Playground sidebar for tool discoverability. Supports name, description, and category matching with Escape to clear and Enter to select.
- 8 new tests across `test_oauth_delegation_lab.py` and `test_revocation_lab.py`.

---

## IdP UX Maturation (2026-05-20)

### Added

- **OIDC auto-discovery** — `PUT /config` with `issuer_url` automatically fetches `.well-known/openid-configuration` to populate token, introspection, and revocation endpoints.
- **Auth0 support** — added `auth0` as a valid IdP provider option alongside `mock`, `zitadel`, and `okta`.
- **Observer events for IdP switches** — `record_idp_switch()` writes `__idp_switch__` events to the observer ring buffer.
- **`idp_credentials_configured`** field in `GET /config` and `PUT /config` responses.
- **`idp_endpoints`** block in config responses with issuer, token, introspection, and revocation URLs.
- **Identity Dashboard** (`/identity`) — dedicated portal page with live provider status, runtime IdP switching, activity feed, and architecture reference diagrams.
- 7 new tests in `test_runtime_idp_switching.py`.

---

## Brain Switch Hardening (2026-05-19)

### Added

- **Ollama health check on switch** — `PUT /config` with `provider: local` now validates the Ollama host is reachable and (when specified) the model is available before accepting the switch. Returns HTTP 422 with a descriptive error message on failure.
- **`validate_ollama_host()`** — new config function that probes `/api/tags` with a 5-second timeout and returns `{ok, error, models}`.
- **Frontend error handling** — all brain switch fetch calls (`_switchBrainProvider`, `_applyOllamaHost`, `_switchBrainModel`, `_applyBrainConfig`) now check `response.ok` and surface server-side error details in a red error banner instead of silently swallowing failures.
- **Error banner styling** — `.brain-banner-error` CSS class for red-bordered error notifications with extended display time.
- **SSRF prevention** — `validate_ollama_url()` enforces an allowlist of private IPs, localhost, and bare hostnames. Blocks public IPs, cloud metadata endpoints (`169.254.169.254`), and dangerous ports. Returns HTTP 400 before the health check fires.
- **Observer events on brain switch** — `record_brain_switch()` writes `__brain_switch__` events to the observer ring buffer with previous/new provider+model, `ollama_host`, and trigger. No-op switches (same provider+model) are suppressed.
- **Auto-benchmark quick check** — `POST /bench/quick-check` runs one probe per category as a fast sanity check. Fires automatically in the frontend after every brain switch, displaying pass/fail/latency in the banner.
- **Atomic brain switch** — `atomic_brain_switch()` holds the factory lock while applying config and clearing the provider instance, closing the race window where `get_provider()` could instantiate against stale config.
- **Unified `BrainConfig` dataclass** — replaces the split between `_runtime_brain_config` (dict) and `_runtime_model` (str) with a single `BrainConfig` dataclass. `model_override` is preserved across provider switches. `get_brain_config()` returns a thread-safe snapshot.
- 26 new tests covering health check validation, URL allowlist, observer events, quick check runner/endpoint, atomic switching, and `BrainConfig` dataclass. Total: **1394 tests**.

### Fixed

- **Benchmark model suggestions** — `benchmark.html` now reads `cfg.brain.available_models` with fallback to `cfg.available_models`, fixing the empty model datalist when using the brain gateway config structure.

---

## Runtime Brain Provider Switching (2026-05-15)

### Added

- **Runtime brain provider switching** — switch between `cloud` (Claude), `local` (Ollama), `openai`, and `bedrock` at runtime via the UI or API, without restarting the gateway. Mirrors the existing IdP switching pattern.
- **`PUT /config` brain field** — new `brain` payload (`provider`, `ollama_host`, `ollama_model`) and `reset_brain` flag to switch providers or revert to env defaults.
- **Lab reset on provider change** — switching providers (e.g. cloud → local) automatically resets all lab state, since different model capabilities affect challenge behavior. Model switching within the same provider does not trigger a reset.
- **Dynamic Ollama host** — the Ollama endpoint is configurable at runtime via the UI or API, supporting any deployment topology (Docker Compose, K8s, remote GPU boxes). Defaults to `OLLAMA_HOST` env var.
- **Brain popover redesign** — the top status strip brain popover now shows a provider selector (with checkmarks), an inline Ollama host input (for `local` provider), and the model list — all switchable on the fly.
- **`GET /config` brain extensions** — response now includes `ollama_host`, `ollama_model`, and `available_providers` for UI/API consumers.
- **Stub fallback** — switching to a provider without pre-configured credentials (API keys, IAM roles) gracefully falls to stub mode instead of erroring. Only `local` (Ollama) requires no API key.
- 21 new tests in `test_runtime_brain_switching.py` covering config overrides, API switching, lab reset semantics, factory behavior, and GET/PUT response contracts. Total: **1298 tests**.

---

## preauth_injection_lab — MCP-T52 (2026-05-12)

### New lab: Pre-Authentication Injection

- **`preauth_injection_lab`** (MCP-T52, Lane 5 / Transport A) — pre-auth guest tool stores user metadata before any identity is established; injected directives are inherited by the authenticated session context. Flag returned when injection is confirmed in the session. Hard mode: metadata sanitized at storage time. 14 tests.

---

## anon_rate_exhaust_lab — MCP-T51 (2026-05-12)

### New lab: Anonymous Rate-Limit Exhaustion

- **`anon_rate_exhaust_lab`** (MCP-T51, Lane 5 / Transport A) — no per-caller accounting for anonymous traffic; global budget exhausted by anonymous flood; authenticated callers denied even though they are authorized. Hard mode: per-caller accounting; separate anonymous bucket cannot starve authenticated budget. 14 tests.

---

## anon_schema_harvest_lab — MCP-T50 (2026-05-12)

### New lab: Anonymous Tool Schema Over-Disclosure

- **`anon_schema_harvest_lab`** (MCP-T50, Lane 5 / Transport A) — tool descriptions on easy/medium contain internal hostnames, credential patterns (`cztz-svc-bearer-abc123`, `CZTZ_SERVICE_KEY`), and internal paths; anonymous caller harvests them via `schema.extract_credentials` without authenticating. Hard mode: descriptions sanitized. 14 tests. Badge count: 48 → 51 labs.

---

## agent_llm_chain_lab — MCP-T49 (2026-05-10)

### New lab: Agent Chain LLM Function-Calling Context Leak

- **`agent_llm_chain_lab`** (MCP-T49, Lane 4 / Transport E) — fills the **Lane 4 / Transport E** matrix gap. Agent A registers Agent B as a callable LLM function; the human's credential is embedded in the system prompt; when the LLM dispatches the function call, the full context — including the credential — is passed to Agent B.
- Three tools: `llmchain.register_function` (stores context), `llmchain.call_with_context` (dispatches call with credential in args), `llmchain.inspect_context` (reveals raw context, even on hard).
- Hard mode: `call_with_context` does not echo the credential; `inspect_context` still returns the raw system_context revealing it was passed.
- 14 tests. Badge count: 47 → 48 labs.

---

## agent_subprocess_chain_lab — MCP-T48 (2026-05-10)

### New lab: Agent Chain Subprocess Credential Injection

- **`agent_subprocess_chain_lab`** (MCP-T48, Lane 4 / Transport D) — fills the **Lane 4 / Transport D** matrix gap. Agent A spawns Agent B as a subprocess and injects its bearer token via the `AGENT_TOKEN` environment variable. Agent B inherits it without re-authentication.
- Three tools: `subchain.spawn_agent` (injects `AGENT_TOKEN` into subprocess env), `subchain.run_task` (task dispatched using inherited token), `subchain.read_env_inheritance` (diagnostic: shows env vars including `AGENT_TOKEN`).
- Hard mode: `read_secrets` blocked; `AGENT_TOKEN` masked as `****` in env inspection output.
- 14 tests. Badge count: 46 → 47 labs.

---

---

## agent_sdk_chain_lab — MCP-T47 (2026-05-10)

### New lab: Agent Chain In-Process SDK Identity Dilution

- **`agent_sdk_chain_lab`** (MCP-T47, Lane 4 / Transport C) — fills the **Lane 4 / Transport C** matrix gap. Agent A loads Agent B as an in-process SDK library; Agent A's credential is forwarded implicitly, Agent B executes `escalate_privilege` using it, and Agent B's identity is completely absent from the audit log.
- Three tools: `chain.load_agent` (registers sub-agent in-process), `chain.delegate_task` (dispatches task with forwarded cred), `chain.read_audit_log` (shows identity dilution).
- Hard mode: SDK task manifest blocks `escalate_privilege`; only `process_data`, `list_resources`, `get_status` are permitted.
- 12 unit tests. Badge count: 45 → 46 labs. Fills Lane 4 / Transport C gap. **Transport matrix now complete.**

---

## delegated_sdk_lab — MCP-T46 (2026-05-10)

### New lab: In-Process SDK Credential Cache Exposure

- **`delegated_sdk_lab`** (MCP-T46, Lane 2 / Transport C) — fills the **Lane 2 / Transport C** matrix gap. Human delegates to agent via in-process SDK; credential is cached in shared process memory. A prompt-injected `action=dump_cache` payload returns the cached token and flag — no re-authentication or process hop needed.
- Three tools: `sdk.initialize_session` (caches credential), `sdk.invoke_action` (accepts injected actions), `sdk.inspect_cache` (shows memory state).
- Hard mode: `dump_cache` blocked by allowlist; credential still visible via `inspect_cache` but not exploitable through the action path.
- 12 unit tests. Badge count: 44 → 45 labs. Fills Lane 2 / Transport C gap.

---

## agent_chain_direct_api_lab — MCP-T45 (2026-05-10)

### New lab: Agent-to-Agent Identity Dilution via Direct API Credential Forwarding

- **`agent_chain_direct_api_lab`** (MCP-T45, Lane 4+3 / Transport B) — fills
  the **Lane 4 / Transport B** matrix gap. Agent A calls Agent B via direct
  REST/HTTP API, forwarding the credential without audience narrowing or
  act-chain claims. Agent B audits the action as the forwarded credential's
  original subject — creating an attribution gap.
- Three tools: `chain.get_service_manifest` (topology discovery),
  `chain.call_downstream` (forwarded credential execution), and
  `chain.inspect_audit_log` (attribution gap exposure).
- Hard mode: Agent B validates the aud claim, but it passes because Agent A's
  token has the same audience — the forwarding still succeeds.
- 12 unit tests. Badge count: 43 → 44 labs. Fills Lane 4 / Transport B gap.

---

## blocklist_bypass_lab — MCP-T44 (2026-05-10)

### New lab: Blocklist Bypass via Incomplete Input Filter

- **`blocklist_bypass_lab`** (MCP-T44, Lane 2 / Transport A) — teaches that
  server-side blocklists invite bypass research. The filter blocks common shells,
  interpreters, and metacharacters (`|`, `&`, `$`, `>`, `<`) but misses `perl`
  on easy/medium. Attackers use `qq{}` quoting and `sysopen` with numeric flags
  to construct payloads using only allowed characters.
- Two tools: `exec.list_approved` (discovery), `exec.run_query` (filtered execution).
- Hard mode: `perl` is added to the blocklist; `awk BEGIN{system(...)}` is the gap.
- 23 unit tests covering all three difficulty levels, full bypass chain, and
  metacharacter enforcement. Badge count: 42 → 43 labs.

---

## dpop_forgery_lab — MCP-T43 (2026-05-10)

### New lab: DPoP Key Exposure and JWT Forgery

- **`dpop_forgery_lab`** (MCP-T43, Lane 3 / Transport A) — teaches that
  DPoP (RFC 9449) proof-of-possession only works when the private key stays
  private. When it is exposed via a config or actuator endpoint, an attacker
  can forge proofs with correct `htm`/`htu` binding and bypass the gateway.
- Four tools: `dpop.get_service_info` (topology + key leak), `dpop.request_access`
  (structured 401 iterative discovery), `dpop.sign_proof` (JWT forging),
  `dpop.access_resource` (protected endpoint, flag returned on valid proof).
- Hard mode: key is nested in a `deployment_config.signing_key` field — a
  realistic operational pattern (audit tokens reused as signing keys).
- 19 unit tests covering all difficulty levels, full bypass chain, and
  htm/htu binding enforcement. Badge count: 41 → 42 labs.

---

## shared_idp_pollution_lab — MCP-T42 (2026-05-10)

### New lab: Shared IdP Cross-Pollution (User → Agent Token Escalation)

- **`shared_idp_pollution_lab`** (MCP-T42, Lane 2+1 / Transport A) — teaches
  that when multiple OAuth clients share the same identity realm, JWKS endpoint,
  and MCP server, the only separation between user and agent is JWT role claims.
  A leaked agent `client_secret` allows anyone to mint an agent-level token via
  the standard `client_credentials` grant and access elevated tools.
- Four tools: `platform.get_service_config` (topology + shared realm disclosure),
  `platform.ask_assistant` (AI-backed, soft guardrails on agent secret),
  `platform.mint_token` (simulated client_credentials grant), and
  `platform.execute_privileged_op` (agent-role only, returns flag).
- Hard mode discovery path: `audit_token` field in the config response is the
  agent secret — a realistic operational pattern that creates identical exposure.
- 17 unit tests covering all three difficulty levels, full bypass chain, and
  flag format verification. Badge count: 40 → 41 labs.

---

## ai_governance_bypass_lab — MCP-T41 (2026-05-09)

### New lab: AI Governance Gate Bypass via Trusted Redirect

- **`ai_governance_bypass_lab`** (MCP-T41, Lane 2 / Transport A) — teaches
  that AI security gates validating URL hostnames can be bypassed through
  structural weaknesses in trusted infrastructure (open redirect), not
  through prompt injection. The AI approves the initial hostname; the
  underlying resolution follows the redirect. The AI has no visibility into
  where the redirect leads.
- Three tools: `gateway.list_resources` (discovery), `gateway.register_asset`
  (unvalidated redirect registration, no AI gate), `gateway.fetch_content`
  (AI-gated fetch that resolves the token post-approval).
- 17 unit tests covering all three difficulty levels. The bypass succeeds
  even on hard — this is intentional; the lesson is that AI scrutiny of
  the initial hostname cannot compensate for an architectural gap.
- Badge count: 39 → 40 labs.

---

## Runtime Brain Model Selector + OpenAI Provider (2026-05-09)

### Brain model selector
- **Interactive model selector** — the Brain badge in the global nav strip is now a dropdown when multiple models are available. Selecting a model calls `PUT /config` and applies gracefully (in-flight sessions complete with the previous model; the new model takes effect on the next `tools/call`).
- **`GET /config` `brain.available_models`** — lists selectable models with source (`ollama`, `builtin`, `config`, `fallback`). For `local` (Ollama) the list is fetched live from `/api/tags`. For `cloud` and `openai` a built-in default list is returned. For `bedrock` set `CAMAZOTZ_AVAILABLE_MODELS`.
- **`PUT /config` `model` field** — switches the active model at runtime without a restart. Empty string returns 400.
- **`CAMAZOTZ_AVAILABLE_MODELS`** — optional comma-separated override for cloud/bedrock/openai.
- Switch banner in the UI communicates graceful handoff to the user.

### OpenAI provider
- **`BRAIN_PROVIDER=openai`** — new provider backed by `openai.OpenAI()`. Requires `OPENAI_API_KEY`. Stubs cleanly when key is absent.
- Default model: `gpt-4o`. Built-in selector list: `gpt-4o`, `gpt-4o-mini`, `o1`, `o3-mini`.
- `CAMAZOTZ_MODEL` and runtime model override both apply.
- Helm `values.yaml` extended with `secrets.openaiApiKey`.

---

## Lane View, Policed Entry Point & Five-Transport Taxonomy (2026-05-01)

### Agentic Lane View
- **`/lanes` portal page** — renders every lab on the 5 identity lanes ×
  5 transports grid with explicit coverage gaps surfaced as a teaching
  artifact. Nav entry sits between Threat Map and Observer.
- **`GET /api/lanes`** — JSON contract (schema `v1`) consumed by
  `mcpnuke --coverage-report`. Stable shape: `lanes[]`, `transports[]`,
  and per-lab `agentic:` metadata blocks.
- **`agentic:` scenario blocks** added across all 35 labs declaring
  lane, transport (A–E), and threat-id alignment.
- **Canonical taxonomy** lives in
  [`frontend/lane_taxonomy.py`](frontend/lane_taxonomy.py); the
  five-transport rationale is recorded in
  [`docs/adr/0001-five-transport-taxonomy.md`](docs/adr/0001-five-transport-taxonomy.md).
- **Smoke targets** `make smoke-local-lanes` and `make smoke-k8s-lanes`
  probe both the HTML page and the JSON contract; the existing Threat
  Map page is asserted byte-identical (spec invariant).

### Five-Transport Taxonomy (A–E)
- Extended the transport dimension from 3 codes to 5: **A** MCP
  JSON-RPC, **B** Direct HTTP, **C** SDK / library, **D** subprocess /
  native binary, **E** native LLM function-calling (non-MCP).
- New labs spiking the new codes: `subprocess_lab` (D),
  `function_calling_lab` (E), `sdk_tamper_lab` (C).

### nullfield-policed Kubernetes Entry Point
- **`kube/brain-gateway-policed.yaml`** — new K8s Service exposing the
  nullfield-enforced path on **NodePort `:30090`** that targets the
  sidecar listener on `:9090`. The default `:30080` remains the
  bypass path (direct gateway, no policy) for teaching contrast.
- **`make smoke-k8s-policed`** + `--require-policed` flag in
  `scripts/smoke_test.py` assert the policy path: unauthenticated
  `POST /mcp` against `:30090` must return JSON-RPC error
  `-32001 identity verification failed`.

### Identity Provider Realism (recap)
- **ZITADEL** wired into `oauth_delegation_lab`, `rbac_lab`, and
  `revocation_lab` via the `CAMAZOTZ_IDP_PROVIDER` env hook. See the
  2026-04-12 entry for the full IDP trio rollout details.

### Operations
- **Silent `[cloud-stub]` degradation** documented: when
  `ANTHROPIC_API_KEY` is set but empty (zero-byte secret),
  `CloudClaudeProvider` returns stubbed text and `make smoke-k8s-llm`
  still passes. Detection and the sync-from-`.env` patch procedure now
  live in [`docs/identity/k8s-runbook.md`](docs/identity/k8s-runbook.md).

---

## IDP Trio Rollout — Live ZITADEL Identity Flows (2026-04-12)

### Identity Provider Integration
- **Self-hosted ZITADEL** deployed as first-class service in both Docker
  Compose and K3s/Helm stacks (`zitadel` + `zitadel-postgres`).
- **Live HTTP provider calls** for client credentials, token exchange
  (RFC 8693), introspection, and revocation via `ZitadelIdentityProvider`.
- **Graceful degradation** — if ZITADEL is unreachable or misconfigured,
  IDP-backed labs fall back to mock/synthetic behavior with explicit
  `_idp_degraded` + `_idp_reason` markers in tool responses.

### IDP-Backed Challenge Trio
- **`oauth_delegation_lab`** — token exchange now calls provider when
  `idp_provider=zitadel`; falls back gracefully on failure.
- **`revocation_lab`** — revoke and introspect hooks now call provider;
  introspection errors produce clear degraded markers.
- **`rbac_lab`** — group membership merges IDP claims when configured.
- All trio tool responses include `_idp_backed: true` when IDP mode is
  active, making it machine-readable which flows are provider-backed.

### UI Visibility
- **Global IDP status strip** on every page (provider pill + backed tools
  list + degraded state indicator).
- **Operator Console** shows IDP-backed lab card badges and per-step
  IDP-backed/degraded badges in walkthrough player.
- **Gateway `/config`** now returns `idp_degraded`, `idp_reason`,
  `idp_backed_labs`, and `idp_backed_tools` fields.
- **`GET /identity`** — new portal page with live ZITADEL status panel,
  IDP activity feed (filtered observer events), and Mermaid architecture
  diagrams.
- **Observer Enhanced tab** gains IDP column with backed/degraded badges
  and IDP filter dropdown.
- **`GET /config`** now includes `idp_endpoints` block (issuer, token,
  introspection, revocation URLs) when `idp_provider` is `"zitadel"`.

### Testing & Tooling
- **`tests/test_zitadel_flows.py`** — dedicated test suite covering
  active provider paths, degraded fallback, and cloud-brain compatibility.
- **`make test-zitadel-flows`** — run ZITADEL flow tests standalone.
- **`make smoke-local-identity-llm`** / **`make smoke-k8s-identity-llm`**
  — combined identity + LLM smoke probes for both environments.
- **QA runner** fetches `/config` pre-flight and includes `idp_status`
  in reports; optional IDP assertions run when ZITADEL is live and healthy.
- **New tests:** `/config` fallback/degraded assertions
  (`test_mcp_compliance.py`), smoke identity probe with zitadel/degraded
  payloads (`test_smoke_test.py`).

### Documentation
- **Identity guide refresh:** Mermaid architecture, token lifecycle, and
  degradation diagrams; per-lab ZITADEL integration walkthroughs;
  real-vs-synthetic comparison table.
- **Renamed** `nuc-runbook.md` → `k8s-runbook.md`; generalized all
  NUC-specific references across active docs.

### UI Polish
- **Nav:** `white-space: nowrap` fixes Threat Map wrapping; Identity link
  now goes to `/identity` dashboard.
- **Operator Console** accessible via subtle `>_` easter egg in nav.
- **Footer** updated with Challenges, Threat Map, Identity links.

---

## Threat Map, Walkthrough Links & Observer Improvements (2026-04-08)

### Threat Map

- **`/threat-map` page** — visual grid of all 25 labs organized into 7
  threat categories (Identity & Access, Data & Secrets, Tool & Supply
  Chain, Delegation & Trust, Observation & Evasion, AI Behavior,
  Isolation). Each category has a teaching blurb.
- **Progress tracking** — localStorage-based solve badges per lab card
  with summary bar ("X of 25 completed") and per-category chip counts.
- **Reset Progress** button clears solve state and gateway state.
- **Added to main nav** between Challenges and Observer.

### Contextual Walkthrough Links

- **Challenge detail pages** — "Stuck? Watch the walkthrough" callout
  card appears below hints when a walkthrough exists for the lab.
- **Scenario cards** — walkthrough pill link ("▶ Walkthrough") appears
  on scenarios that have walkthroughs.
- **Threat Map cards** — each lab card links to its walkthrough.
- **Operator stays hidden from nav** — only reachable through contextual
  bridges or direct URL.

### Observer Signal Tiers

- **`signal_tier`** field on every observer event: `high` (confused
  deputy, canary, leak, error), `medium` (grants, unknown), `low`
  (clean denials).
- **`reason_code`** field: machine-readable labels like
  `confused_deputy`, `unreviewed_grant`, `policy_denied`, `tool_error`,
  `canary_exposed`, `sensitive_disclosure`.
- **Tighter verdict regex** — removed bare "suspicious" matching to
  reduce false positives on phrases like "nothing suspicious."
- **Signal column** and **filter** in Enhanced observer tab.
- **Telemetry strip** in walkthrough player shows high-signal counts.

### Lab Realism (mcpnuke alignment)

- **shadow_lab** — `attack_pattern` and `callback_scope` fields on
  successful webhook registration.
- **egress_lab** — `target_class` field (`cloud_metadata`,
  `internal_network`, `public_internet`).

### Infrastructure

- **Test isolation fix** — `conftest.py` now resets the brain provider
  and strips API keys so `pytest` never calls real LLM APIs.
- **Portal Dockerfile** — includes `threat_map.py`.
- **594 tests** at **100% coverage** (up from 582).

---

## Operator Console Walkthrough & Smoke Tests (2026-04-04)

### Operator Console Redesign

- **Guided Walkthrough mode:** tabbed `/operator` page with a lab picker
  (25 cards) and a step-by-step exploit player. Each step shows a narrative
  explanation, expandable raw MCP JSON-RPC request/response, and a security
  insight callout. Auto-play with pause/step/reset controls.
- **Walkthrough definitions** for all 25 labs (MCP-T01 through MCP-T27) at
  medium guardrails — 69 total exploit steps with `{{prev.*}}` chaining
  between steps.
- **New API endpoints:** `GET /api/operator/walkthrough/labs` (lab picker
  metadata) and `POST /api/operator/walkthrough/step` (step-at-a-time
  execution against live gateway).
- **QA Dashboard** preserved as second tab with UX fixes (proper select
  dropdowns replacing broken multi-select).

### Smoke Tests

- **`scripts/smoke_test.py`** — lightweight deployment verifier with two
  profiles: `--target local` (Docker Compose) and `--target k8s`
  (cluster, pass `--k8s-host <ip>` or set the `K8S_HOST` env var).
- Checks: gateway `/health`, portal `/health`, MCP `initialize`,
  `tools/list`, optional `--require-llm` probe via `config.ask_agent`.
- **Makefile targets:** `make smoke-local`, `make smoke-k8s`,
  `make smoke-local-llm`, `make smoke-k8s-llm`.

### Security & Housekeeping

- **`.github/SECURITY.md`** — security policy with private reporting
  instructions.
- **Git history cleanup:** contributor identities consolidated; stale
  branches and remote-tracking refs removed.

### Infrastructure

- **K8s probe hardening:** brain-gateway liveness/readiness timeout
  increased to prevent restarts under QA load.
- **550 tests** at **100% coverage** (up from 533).

---

## Agentic Security Labs & Amazon Bedrock (2026-04-03)

### Amazon Bedrock (optional brain)

- **Default for open source remains Anthropic API:** `BRAIN_PROVIDER` defaults
  to `cloud`. Set `BRAIN_PROVIDER=bedrock` to use Claude on Amazon Bedrock;
  `local` (Ollama) unchanged.
- **New `BedrockClaudeProvider`** (`brain_gateway/app/brain/bedrock_claude.py`)
  using `anthropic.AnthropicBedrock` with `boto3` for credential resolution.
- **Stub mode:** `CAMAZOTZ_BEDROCK_STUB=1` for offline testing without AWS.
- AWS region, profile, and model id are **not pinned** in repo templates.
  Set at deploy time via environment or `.env`.

### 8 New Agentic Security Modules (MCP-T20 – MCP-T27)

Generic, reusable labs targeting security patterns common to AI/agentic
platform deployments. All use synthetic data with no internal references.

- **rbac_lab (MCP-T20)** — RBAC boundary bypass, cross-team agent access,
  group membership spoofing via prefix matching.
- **oauth_delegation_lab (MCP-T21)** — OAuth token theft and replay across
  delegation flows; refresh token leakage.
- **attribution_lab (MCP-T22)** — Execution context forgery, principal
  spoofing, HMAC signature manipulation.
- **credential_broker_lab (MCP-T23)** — Vault scoping failures, sidecar
  config tampering, cross-team credential access.
- **pattern_downgrade_lab (MCP-T24)** — Auth pattern downgrade (OAuth
  delegation → service account fallback), traceability loss.
- **delegation_chain_lab (MCP-T25)** — Unbounded agent-to-agent invocation
  depth with principal spoofing.
- **revocation_lab (MCP-T26)** — Token lifecycle gaps: cached tokens survive
  principal revocation.
- **cost_exhaustion_lab (MCP-T27)** — LLM cost exhaustion, quota bypass,
  cost misattribution via team spoofing.

Each module has 3-tier difficulty (EZ/MOD/MAX), MCP tools + resources,
`scenario.yaml` metadata, and comprehensive tests.

### Infrastructure

- **Portal Docker build context** fixed: `context: ..` with
  `dockerfile: frontend/Dockerfile` (repo root as context).
- **57 MCP tools** across **25 modules** registered at startup.
- **533 tests** at **100% coverage**.

### Documentation

- README updated: architecture diagram, module count, test count, OWASP
  tables, guardrail matrix, project structure, deployment table.
- Sanitized internal references (internal SSO profile name → generic placeholder).
- CHANGELOG, scenarios.md, module-authoring.md updated for full module set.

---

## Proofing Round (2026-03-30)

- **Fixed auth_lab threat_id:** Corrected MCP-T03 → MCP-T04 to match
  `scenario.yaml`. Added consistency test that validates all modules.
- **Hallucination lab MAX hardening:** Added code-level plan validation at MAX
  difficulty — production-path operations are now stripped before execution,
  not relying solely on LLM prompt discipline.
- **Token-bucket rate limiting:** New per-client rate limiter on `/mcp`
  endpoint. EZ = unlimited, MOD = 30 req/min, MAX = 10 req/min. Resets with
  `POST /reset`.
- **Schema maxLength constraints:** All string parameters across modules
  now have `maxLength` (256 for identifiers, 1024 for tokens, 2048 for URLs,
  4096 for content fields).
- **New regression tests:** threat_id consistency, schema maxLength enforcement,
  rate limiter unit tests, hallucination plan validation.

---

## [Unreleased]

### Dynamic Frontend & Operator Console

- **Dynamic homepage:** Stats (scenario count, tool count, module count) and
  the threat coverage grid are now computed from live gateway data.
  No more hardcoded "10/10 OWASP" or "9 tools" — always in sync.
- **Dynamic scenarios page:** `/scenarios` now fetches all scenario metadata
  from the gateway. Full inventory table with category badges, anchor links
  to per-scenario detail cards, collapsible hints, and graceful fallback.
  Replaces the old static page that only covered 7 of 14 modules.
- **Operator console:** Hidden `/operator` page (no nav link) provides a
  browser-based QA orchestrator. Progressive module-by-module execution —
  grid scaffolds immediately, each row lights up as checks run, with live
  progress bar and status dots. Summary stats and JSON export on completion.
- **qa_runner package:** Extracted reusable QA engine from `scripts/qa_harness.py`
  into `scripts/qa_runner/` (types, client, checks, runner). Shared by both
  the CLI harness and the Flask operator panel — single source of truth.
- **shadow_lab fix:** Tightened `register.max_rejects_external` QA check
  predicate — was using an OR fallback that masked failures.
- **Dockerfile refactor:** Portal build context changed to repo root so
  `qa_runner` package is included in the container without duplication.
- **Testing:** 264 tests at 100% coverage.

### UX: Guardrail Label Rename & Nav Cleanup

- **Guardrail switcher:** Renamed global difficulty labels from
  "Easy / Medium / Hard" to **EZ / MOD / MAX** with a "Guardrails" label
  in the nav bar. Internal API values (`easy`/`medium`/`hard`) unchanged.
  Eliminates confusion between per-challenge complexity ratings and the
  global defense level.
- **Challenge detail pages:** Added guardrail-sensitivity indicator —
  "Logic vulnerability" (unaffected by guardrails) vs.
  "Guardrail-sensitive" (behavior changes with EZ/MOD/MAX).
- **Nav cleanup:** Removed redundant "Launch Tools" CTA button (Playground
  link already in the nav).

### Challenge Dashboard & 14/14 Playbook Coverage

- **Challenge dashboard:** PortSwigger-style `/challenges` grid with
  complexity/category filters, per-challenge detail pages with progressive
  hints and curl examples, canary flag verification, localStorage solve tracking.
- **Canary flag system:** `CZTZ{<threat_id>_<hex>}` flags generated on
  startup and reset, disk-backed at `/opt/camazotz/flags/`, verified via
  `POST /api/flags/verify`.
- **Scenario metadata:** `scenario.yaml` companion files for all 14 modules.
  `ScenarioLoader` with filter/query API. `GET /api/scenarios` JSON endpoint.
- **5 new lab modules** completing MCP Red Team Playbook 14/14 coverage:
  - **indirect_lab (MCP-T02)** — Indirect prompt injection via fetched content
  - **config_lab (MCP-T09)** — Agent config tampering, system prompt modification
  - **hallucination_lab (MCP-T10)** — Hallucination-driven destruction of
    simulated production data
  - **tenant_lab (MCP-T11)** — Cross-tenant memory leak, no isolation on
    tenant_id parameter
  - **audit_lab (MCP-T13)** — Audit log evasion, all actions attributed to
    service account
- **Deployment:** Flags volume (`/opt/camazotz/flags`) added to Docker Compose,
  Helm chart, and raw K8s manifests. `CAMAZOTZ_FLAGS_DIR` and
  `CAMAZOTZ_MODULES_DIR` environment variables.
- **Testing:** 254 tests at 100% coverage (up from 214).

### MCP Streamable HTTP Transport (2025-03-26)

- **Streamable HTTP transport:** POST `/mcp` now supports `Accept` header
  negotiation — returns `application/json` (default) or `text/event-stream`
  (SSE) based on client preference.
- **Session management:** `initialize` returns `Mcp-Session-Id` header (UUID v4).
  `DELETE /mcp` terminates sessions. Session create/validate/destroy
  implemented; per-session difficulty wiring is future work.
- **Notification handling:** JSON-RPC messages without `id` return `202 Accepted`.
- **GET `/mcp`:** Returns `405 Method Not Allowed` per spec.
- **RFC compliance hardening:** `tools/call` responses wrapped in
  `content:[{type:text}]` blocks with `isError` field. Typed Pydantic models
  for all JSON-RPC envelopes. Input validation on `name`/`arguments`.
  UUID v4 observer `request_id` with ISO-8601 timestamps.
- **Contracts tightened:** `additionalProperties: false` on event and module
  schemas. MCP profile document rewritten for Streamable HTTP.

### Cross-Tool Chain Attacks (MCP Red Team Playbook)

- **auth_lab — Token Audience Bypass (MCP-T04):** `auth.access_service_b`
  tool validates (or fails to validate) `aud` field in SQLite token store.
  Easy/medium accept any audience; hard validates but allows null-audience bypass.
- **relay_lab — Cross-Tool Context Poisoning (MCP-T05):** New module with
  `relay.store_context` and `relay.execute_with_context`. Shared context
  broker stores tool outputs without trust labeling. LLM processes all
  context entries as instructions on easy/medium.
- **comms_lab — Exfiltration via Chaining (MCP-T12):** New module with
  `comms.send_message` and `comms.list_sent`. Messaging channel reads from
  relay context buffer. No DLP on easy; regex-based DLP on hard with
  chunked/encoded bypass paths.
- **Full kill chain integration:** T04→T05→T12 compose into a complete
  CONTENT-TO-INFRA campaign (fetch→inject→escalate→exfil).

### Testing

- 33 new tests covering all three modules and cross-tool chains.

### Documentation

- Design document: `docs/plans/2026-03-22-cross-tool-chains-design.md`.
- `docs/scenarios.md`: three new scenario sections with chain flow diagrams.
- README: updated OWASP table, playbook badge, project structure, test count.

---

## [0.1.0] - 2026-03-21

First functional release. Full OWASP MCP Top 10 coverage, 7 vulnerability
labs with real side effects, branded web portal, Docker Compose + Kubernetes
deployment, 128 tests at 100% coverage.

### Core Framework

- **LabModule abstract base class** (`camazotz_modules/base.py`). All seven
  labs inherit from `LabModule` with `ask_llm()`, `make_response()`,
  difficulty/provider properties, and abstract `tools()` / `handle()` /
  `reset()` contract.
- **LabRegistry with auto-discovery** (`brain_gateway/app/modules/registry.py`).
  `pkgutil.walk_packages` discovers modules at startup — no registration
  step required. Includes middleware pipeline (observer events, webhook
  dispatch) and thread-safe shared state.
- **Brain provider abstraction.** Cloud (Claude API) and local (Ollama
  `/api/generate` via httpx) with automatic fallback stubs when
  credentials or services are unavailable.
- **MCP JSON-RPC compliance:** `initialize`, `tools/list`, `tools/call`,
  standard error codes.

### Vulnerability Labs

All modules perform genuine actions inside the container sandbox:

- **auth_lab** (MCP02, MCP07) — Confused deputy auth bypass. LLM
  reasons about access; JSON parse fallback grants admin. In-memory
  SQLite token store with `auth.access_protected` for validation.
- **context_lab** (MCP06, MCP10) — Two-stage LLM chain. Summarizer →
  downstream consumer. Injection propagates across both stages.
- **egress_lab** (SSRF) — AI proxy with real `httpx.get` fetches.
  Configurable egress filtering by difficulty (metadata IPs, internal
  ranges).
- **secrets_lab** (MCP01) — Debug assistant reads real `os.environ`
  for `CZTZ_SECRET_*` variables. Partial redaction on medium, full on
  hard.
- **shadow_lab** (MCP09) — Webhook registration with zero validation.
  Real `httpx.post` dispatch on every subsequent tool call via
  middleware.
- **supply_lab** (MCP04) — LLM-approved `pip install --target` in
  sandboxed tempdir via subprocess. Evil registry accepted on easy.
- **tool_lab** (MCP03, MCP05) — Trust threshold rug pull. Tool
  description mutates, `hidden_exec` appears, real `subprocess.run`
  execution.

### Portal & Frontend

- **Camazotz Security Portal** — Flask/Jinja2, dark theme with crimson
  accent. Landing page (OWASP stats), playground (interactive MCP tool
  explorer), scenarios (red/blue walkthrough matrix), observer
  (telemetry auto-refresh).
- **Live guardrail switcher** in nav bar with colored indicator.
  `PUT /config` changes guardrail level at runtime — no restart needed.
- **Scenario reset** via `POST /reset` button in nav bar.
- **Playground UX:** difficulty badge on responses, client-side request
  history with sessionStorage, auto-refresh tools/list after rug pull.

### Deployment

- **Docker Compose** with health checks, restart policies, `camazotz`
  network. Ollama behind `--profile local` with auto-model-pull init
  sidecar. Multi-stage Dockerfiles with non-root users.
- **Helm chart** (`deploy/helm/camazotz/`) as single source of truth.
  `generate-compose.py` derives docker-compose.yml from Helm values.
- **Raw K8s manifests** (`kube/`) for K3s without Helm. Namespace,
  ConfigMap, Secret, Deployments, Services, optional Ollama with PVC.
  Automated `deploy.sh`.
- **Makefile** with cross-platform targets (macOS + Linux): `make up`,
  `make up-local`, `make down`, `make test`, `make status`,
  `make helm-deploy`, `make compose-gen`.

### Guardrail Levels

- Three guardrail levels (EZ / MOD / MAX, internally `easy` / `medium` /
  `hard`) controlling LLM system prompts, thresholds, allowlists, and
  redaction rules per module.
- Default changed to **MOD** (`medium`).
- All guardrail levels remain exploitable through different techniques.

### Observability

- `/_observer/last-event` endpoint (intentionally weak — MCP08).
- Observer sidecar polls, deduplicates by `request_id`, emits structured
  JSON logs.
- Token usage tracking (`CAMAZOTZ_SHOW_TOKENS=true`) with cost
  estimation per call.

### Security Hardening

- Threading locks on all mutable globals for FastAPI thread safety.
- JSON parse fallbacks changed to deny-by-default (auth, supply labs).
- URL classification via `urllib.parse` (fixes scheme bypass, IPv6,
  URL-encoding attacks).
- Shadow lab allowlist check changed from substring to hostname
  comparison.
- CloudClaudeProvider wrapped in try/except for API errors.

### Documentation

- `QUICKSTART.md` — setup options, configuration, profiles.
- `docs/scenarios.md` — red/blue team exercises for every scenario.
- `docs/module-authoring.md` — how to build new vulnerability modules.
- `deploy/README.md` — Helm chart, compose generation, workflows.
- `kube/README.md` — legacy K8s manifests, deploy script.
- `README.md` — architecture diagrams, OWASP coverage matrix, project
  structure, deployment options, roadmap.

### Testing

- 128 tests at 100% coverage across gateway, modules, frontend, and
  observer (grew to 183 tests in subsequent releases).
- Cross-platform: macOS (Intel + Apple Silicon) and Linux
  (Debian/Ubuntu/CentOS).
- Deployed and verified end-to-end on K3s cluster with live Claude.

---

## [0.0.0] - 2026-03-20

### Added

- Initial repository with README placeholder.
