.PHONY: help up up-local up-okta up-policed up-scan down logs test test-zitadel-flows build clean status ps env compose-gen helm-template qa qa-json smoke-local smoke-k8s smoke-local-llm smoke-k8s-llm smoke-local-identity smoke-k8s-identity smoke-local-identity-llm smoke-k8s-identity-llm smoke-local-lanes smoke-k8s-lanes smoke-k8s-policed feedback-loop-print feedback-loop-dry feedback-loop-apply campaign campaign-print campaign-list

COMPOSE := docker compose -f compose/docker-compose.yml
COMPOSE_POLICED := docker compose -f compose/docker-compose.yml -f compose/docker-compose.nullfield.yml
COMPOSE_OKTA := docker compose -f compose/docker-compose.yml -f compose/docker-compose.okta.yml
COMPOSE_RUNNER := docker compose -f compose/docker-compose.yml -f compose/docker-compose.runner.yml
ENV_FILE := compose/.env
OKTA_ENV_FILE := compose/.env.okta

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

env: ## Create .env from example if missing
	@test -f $(ENV_FILE) || cp compose/.env.example $(ENV_FILE)
	@grep -q '^RUNNER_TOKEN=.' $(ENV_FILE) || echo "RUNNER_TOKEN=$$(python3 -c 'import secrets; print(secrets.token_hex(20))')" >> $(ENV_FILE)
	@echo "$(ENV_FILE) ready — add ANTHROPIC_API_KEY for cloud, or BRAIN_PROVIDER=bedrock + AWS settings"

build: env ## Build all container images
	$(COMPOSE) --env-file $(ENV_FILE) build

up: env ## Start stack (gateway + portal; default brain: Anthropic API)
	$(COMPOSE) --env-file $(ENV_FILE) up -d --build
	@echo ""
	@echo "  Portal:  http://localhost:3000"
	@echo "  Gateway: http://localhost:8080"
	@echo ""

up-local: env ## Start with local provider (Ollama)
	BRAIN_PROVIDER=local $(COMPOSE) --env-file $(ENV_FILE) --profile local up -d --build

up-okta: env ## Start stack with external Okta identity (no bundled ZITADEL)
	@test -f $(OKTA_ENV_FILE) || (echo "Missing $(OKTA_ENV_FILE) — copy compose/.env.okta.example and fill in your Okta org values" && exit 1)
	$(COMPOSE_OKTA) --env-file $(ENV_FILE) --env-file $(OKTA_ENV_FILE) up -d --build
	@echo ""
	@echo "  Portal:  http://localhost:3000"
	@echo "  Gateway: http://localhost:8080  (identity: Okta)"
	@echo ""

up-policed: env ## Start stack with the nullfield sidecar overlay (adds :9090 policed + :9091 admin)
	$(COMPOSE_POLICED) --env-file $(ENV_FILE) up -d --build
	@echo ""
	@echo "  Bypass:    http://localhost:8080  (brain-gateway direct, no policy)"
	@echo "  Policed:   http://localhost:9090  (nullfield -> brain-gateway)"
	@echo "  Admin:     http://localhost:9091  (nullfield status / metrics)"
	@echo "  Portal:    http://localhost:3000"
	@echo ""
	@echo "  Run the agentic feedback loop: make feedback-loop-print"
	@echo "  Run with Claude AI analysis:   CLAUDE=1 make campaign SCENARIO=customer-support-bot"
	@echo ""

up-scan: env ## Start stack with the mcpnuke-runner sidecar (adds /scan; requires sibling mcpnuke checkout)
	RUNNER_URL=http://mcpnuke-runner:8090 $(COMPOSE_RUNNER) --env-file $(ENV_FILE) up -d --build
	@echo ""
	@echo "  Portal:  http://localhost:3000        (Scan page: /scan)"
	@echo "  Gateway: http://localhost:8080"
	@echo "  Runner:  http://localhost:8090/health (mcpnuke-runner)"
	@echo ""

down: ## Stop all services and remove containers
	$(COMPOSE) --env-file $(ENV_FILE) --profile local down

clean: down ## Stop services and remove volumes
	$(COMPOSE) --env-file $(ENV_FILE) --profile local down -v
	docker network rm camazotz 2>/dev/null || true

ps: ## Show running services
	$(COMPOSE) --env-file $(ENV_FILE) --profile local ps

status: ## Health check all services
	@echo "brain-gateway:"; curl -sf http://localhost:8080/health 2>/dev/null && echo "" || echo "  DOWN"
	@echo "portal:"; curl -sf http://localhost:3000/health 2>/dev/null && echo "" || echo "  DOWN"
	@echo "ollama:"; curl -sf http://localhost:11434/api/tags 2>/dev/null | head -c 120 && echo "" || echo "  DOWN or not running"

logs: ## Tail logs from all services
	$(COMPOSE) --env-file $(ENV_FILE) --profile local logs -f

logs-gateway: ## Tail brain-gateway logs
	$(COMPOSE) --env-file $(ENV_FILE) logs -f brain-gateway

logs-portal: ## Tail portal logs
	$(COMPOSE) --env-file $(ENV_FILE) logs -f portal

logs-observer: ## Tail observer sidecar logs
	$(COMPOSE) --env-file $(ENV_FILE) logs -f observer

logs-init: ## Tail ollama-init model pull logs
	$(COMPOSE) --env-file $(ENV_FILE) --profile local logs -f ollama-init

test: ## Run pytest with coverage
	uv run pytest -q

test-zitadel-flows: ## Run dedicated ZITADEL flow tests
	uv run pytest -q --no-cov tests/test_zitadel_flows.py

test-v: ## Run pytest verbose
	uv run pytest -v

test-identity: ## Run identity/auth/delegation/DPoP labs only
	uv run pytest -m identity -q --no-cov

test-injection: ## Run prompt-injection/blocklist/SSRF labs only
	uv run pytest -m injection -q --no-cov

test-secrets: ## Run credential-leak/exfiltration/persistence labs only
	uv run pytest -m secrets -q --no-cov

test-governance: ## Run AI-governance/tool-mutation/hallucination labs only
	uv run pytest -m governance -q --no-cov

test-defense: ## Run policy-authoring/response-inspection/budget-tuning labs only
	uv run pytest -m defense -q --no-cov

test-teleport: ## Run Teleport machine-identity labs only
	uv run pytest -m teleport -q --no-cov

test-infra: ## Run infrastructure tests only (no lab tests)
	uv run pytest -m infrastructure -q --no-cov

test-fast: ## Run full suite, skip slow live-path tests
	uv run pytest -m "not slow" -q --no-cov

qa: ## Run QA harness against live gateway (all modules × all guardrails)
	uv run python scripts/qa_harness.py

qa-json: ## Run QA harness with JSON output
	uv run python scripts/qa_harness.py --json

smoke-local: ## Smoke test local Docker Compose target
	uv run python scripts/smoke_test.py --target local

smoke-local-llm: ## Smoke test local target including LLM-backed probe
	uv run python scripts/smoke_test.py --target local --require-llm

smoke-k8s: ## Smoke test k8s target (set K8S_HOST=<node-ip> first)
	uv run python scripts/smoke_test.py --target k8s

smoke-k8s-llm: ## Smoke test k8s target including LLM-backed probe (requires K8S_HOST)
	uv run python scripts/smoke_test.py --target k8s --require-llm

smoke-local-identity: ## Smoke test local target including identity (/config) probe
	uv run python scripts/smoke_test.py --target local --require-identity

smoke-k8s-identity: ## Smoke test k8s target including identity (/config) probe (requires K8S_HOST)
	uv run python scripts/smoke_test.py --target k8s --require-identity

smoke-local-identity-llm: ## Smoke local target including identity and LLM probe
	uv run python scripts/smoke_test.py --target local --require-identity --require-llm

smoke-k8s-identity-llm: ## Smoke k8s target including identity and LLM probe (requires K8S_HOST)
	uv run python scripts/smoke_test.py --target k8s --require-identity --require-llm

smoke-local-lanes: ## Smoke test local target including /lanes + /api/lanes probe
	uv run python scripts/smoke_test.py --target local --require-lanes

smoke-k8s-lanes: ## Smoke test k8s target including /lanes + /api/lanes probe (requires K8S_HOST)
	uv run python scripts/smoke_test.py --target k8s --require-lanes

smoke-k8s-policed: ## Smoke test k8s policed entry point (nullfield enforcement, requires K8S_HOST)
	uv run python scripts/smoke_test.py --target k8s --require-policed

# --- Cross-repo agentic feedback loop -----------------------------------------
#
# Defaults are env-overridable so the same targets work in three deployment
# classes without editing the Makefile:
#
#   1. Local Docker Compose:
#        make feedback-loop-print              (uses localhost:8080 / :9090)
#
#   2. K3s with NodePorts (reference layout shipped in kube/):
#        K8S_HOST=10.0.0.5 make feedback-loop-print
#        => http://10.0.0.5:30080 (bypass) / :30090 (policed)
#
#   3. Generic K8s (EKS / GKE / AKS / vanilla — local kubeconfig already set):
#        BASELINE_URL=https://my-elb.example.com/bypass/mcp \
#        POLICED_URL=https://my-elb.example.com/policed/mcp \
#        make feedback-loop-apply
#
# Campaign mode (Gap 1/2):
#   make campaign SCENARIO=customer-support-bot
#   make campaign SCENARIO=cicd-pipeline-agent    K8S_HOST=192.168.1.85
#   make campaign-print SCENARIO=code-review-agent
#
#   Available scenarios:
#     customer-support-bot  cicd-pipeline-agent  code-review-agent  multi-tenant-saas
#
# SSH_HOST is opt-in. Without it, kubectl runs against your local kubeconfig
# (which is the right behavior for EKS / GKE / minikube). Only set SSH_HOST
# when you specifically want to tunnel via ssh root@host sudo k3s kubectl
# (the NUC reference flow).
#
# Override knobs:
#   SCENARIO      named campaign (see above)                (default: customer-support-bot)
#   BASELINE_URL  bypass entry point URL                    (default: derived)
#   POLICED_URL   nullfield-protected entry point URL       (default: derived)
#   K8S_HOST      cluster node hostname/IP for NodePort defaults
#   K8S_NS        target namespace                         (default: camazotz)
#   SSH_HOST      "user@host" for kubectl-over-ssh         (default: empty)
#   WAIT_SECONDS  apply -> re-scan delay                   (default: 60)
# ------------------------------------------------------------------------------

SCENARIO     ?= customer-support-bot
K8S_NS       ?= camazotz
WAIT_SECONDS ?= 60
CLAUDE_MODEL ?= claude-sonnet-4-20250514

# Set CLAUDE=1 to enable AI-powered analysis on every mcpnuke scan invocation.
# Requires ANTHROPIC_API_KEY to be exported in your shell.
# Example:
#   CLAUDE=1 make campaign SCENARIO=customer-support-bot
#   CLAUDE=1 K8S_HOST=192.168.1.85 make feedback-loop-apply
CLAUDE_FLAG   = $(if $(filter 1,$(CLAUDE)),--claude --claude-model $(CLAUDE_MODEL),)

# URL defaults: prefer explicit BASELINE_URL/POLICED_URL; otherwise derive
# from K8S_HOST (NodePort layout); otherwise fall back to localhost (Compose).
ifeq ($(strip $(BASELINE_URL)),)
  ifeq ($(strip $(K8S_HOST)),)
    BASELINE_URL := http://localhost:8080/mcp
  else
    BASELINE_URL := http://$(K8S_HOST):30080/mcp
  endif
endif
ifeq ($(strip $(POLICED_URL)),)
  ifeq ($(strip $(K8S_HOST)),)
    POLICED_URL := http://localhost:9090/mcp
  else
    POLICED_URL := http://$(K8S_HOST):30090/mcp
  endif
endif

FEEDBACK_LOOP_BASE = uv run python scripts/feedback_loop.py \
	  --baseline-url $(BASELINE_URL) \
	  --namespace $(K8S_NS) \
	  $(if $(strip $(SSH_HOST)),--ssh-host $(SSH_HOST),) \
	  $(CLAUDE_FLAG)

feedback-loop-print: ## Generate the NullfieldPolicy from a baseline scan; do not apply (safe)
	$(FEEDBACK_LOOP_BASE) --mode print

feedback-loop-dry: ## kubectl apply --dry-run=client of the generated policy
	$(FEEDBACK_LOOP_BASE) --mode dry-run

feedback-loop-apply: ## Full round-trip: scan -> generate -> apply -> wait -> re-scan -> diff
	$(FEEDBACK_LOOP_BASE) \
	  --policed-url $(POLICED_URL) \
	  --mode apply \
	  --wait-seconds $(WAIT_SECONDS)

# Campaign targets — uses a pre-authored policy from kube/policies/<SCENARIO>.yaml
# instead of generating one from scan findings (Gap 2 integration).
#
# Usage:
#   make campaign-print SCENARIO=customer-support-bot
#   make campaign       SCENARIO=cicd-pipeline-agent  K8S_HOST=192.168.1.85
#   make campaign-list

campaign-list: ## List available campaign scenarios
	@uv run python scripts/feedback_loop.py --scenario customer-support-bot --help 2>&1 | grep -A5 "Choices:" || \
		echo "  customer-support-bot  cicd-pipeline-agent  code-review-agent  multi-tenant-saas"

campaign-print: env ## Preview scenario policy (scan + show policy; no apply)
	$(FEEDBACK_LOOP_BASE) \
	  --scenario $(SCENARIO) \
	  --mode print

campaign: env ## Full scenario campaign: scan -> load pre-authored policy -> apply -> wait -> re-scan
	$(FEEDBACK_LOOP_BASE) \
	  --scenario $(SCENARIO) \
	  --policed-url $(POLICED_URL) \
	  --mode apply \
	  --wait-seconds $(WAIT_SECONDS)

ZITADEL_SYSTEM_DIR ?= $(HOME)/.camazotz/zitadel-system

zitadel-keygen: ## Write the ZITADEL system API key (once); prints ZITADEL_SYSTEMAPIUSERS for compose/.env
	uv run python scripts/zitadel_bootstrap.py --keygen $(ZITADEL_SYSTEM_DIR)

zitadel-bootstrap: ## Bootstrap ZITADEL service user for non-degraded IDP operation (after zitadel-keygen)
	uv run python scripts/zitadel_bootstrap.py --system-key $(ZITADEL_SYSTEM_DIR)/system-user.pem --write-env
	@echo "Restart brain-gateway to apply: make up"

compose-gen: ## Regenerate docker-compose.yml from Helm values
	uv run python deploy/generate-compose.py
	@echo "compose/docker-compose.yml regenerated from deploy/helm/camazotz/values.yaml"

helm-template: ## Render Helm templates to stdout
	helm template camazotz deploy/helm/camazotz --namespace camazotz

helm-deploy: ## Deploy to K8s via Helm (requires cluster access)
	helm upgrade --install camazotz deploy/helm/camazotz --namespace camazotz --create-namespace

helm-deploy-local: ## Deploy with Ollama enabled
	helm upgrade --install camazotz deploy/helm/camazotz --namespace camazotz --create-namespace --set ollama.enabled=true --set config.brainProvider=local
