# PromptShield — Enterprise LLM Security Gateway & Shadow-AI Firewall

PromptShield is an **OpenAI-compatible HTTP/SSE streaming reverse proxy** that sits between enterprise applications and external LLM providers (OpenAI, Gemini, Anthropic, or the built-in zero-cost Mock LLM). Every prompt and response passes through a low-latency inspection pipeline that blocks prompt injections, redacts secrets/PII *before* data leaves your organization (and safely re-hydrates authorized responses), enforces distributed RPM rate limits and monthly budgets via atomic Redis Lua scripts, routes across providers with automatic failover, and records tamper-evident SHA-256 hash-chained audit logs.

---

## Architecture

```mermaid
flowchart LR
    Client["Enterprise App / Employee"] -->|"Authorization: Bearer ps_live_..."| GW["FastAPI Streaming Proxy\n(/v1/chat/completions)"]
    UI["Next.js Control Plane UI\n(SOC Dashboard)"] -->|"JWT + HttpOnly Refresh"| API["Control Plane API\n(/api/v1/*)"]

    subgraph Pipeline["Real-Time Inspection Pipeline"]
        GW --> Auth["Virtual Key Auth\n& Model Allowlist"]
        Auth --> RL["Rate Limiter & Budgets\n(Redis Lua / In-Memory)"]
        RL --> Detect["Secret + Entropy + PII\n+ Injection Scorer"]
        Detect --> Policy["Policy Engine\n(ALLOW / REDACT / BLOCK)"]
        Policy --> Vault["Ephemeral Redaction\n& Re-hydration Vault"]
    end

    Vault -->|"Sanitized Prompt Only"| Router["Failover Router"]
    Router --> Mock["Mock LLM\n(Zero-Cost Local)"]
    Router --> OpenAI["OpenAI API"]
    Router --> Gemini["Gemini API"]
    Router --> Anthropic["Anthropic API"]

    Policy --> Audit["SHA-256 Hash-Chained\nAudit Ledger"]
    Router --> Usage["Token & Cost\nAttribution"]
    Audit --> DB[("PostgreSQL 16\n(SQLite Local)")]
    Usage --> DB
    RL --> Redis[("Redis 7")]
    GW --> Metrics["Prometheus\n(/metrics)"]
```

## Request Inspection Sequence

```mermaid
sequenceDiagram
    autonumber
    participant C as Client App
    participant P as PromptShield Proxy
    participant R as Redis Lua / Limiter
    participant D as Detection & Policy
    participant L as LLM Provider (Primary/Fallback)
    participant A as SHA-256 Audit Ledger

    C->>P: POST /v1/chat/completions (Bearer ps_live_...)
    P->>P: Verify SHA-256 virtual key hash & model allowlist
    P->>R: Atomic sliding-window RPM & budget check
    alt Over Limit / Budget
        R-->>P: Denied (429 / 402)
        P-->>C: 429 Retry-After or 402 BUDGET_EXCEEDED
    end
    P->>D: Scan secrets, entropy, PII (Luhn), prompt injection (0-100)
    alt Policy = BLOCK
        D-->>P: BLOCK + triggered rules
        P->>A: Append hash-chained BLOCK entry (redacted only)
        P-->>C: 403 PROMPTSHIELD_BLOCKED
    else ALLOW / REDACT / WARN_AND_LOG
        P->>L: Forward sanitized messages (placeholders only)
        L-->>P: JSON or SSE token stream (failover on 429/5xx)
        P->>P: Re-hydrate placeholders for authorized caller & wipe vault
        P->>A: Append hash-chained audit entry + record usage/cost
        P-->>C: Response + X-PromptShield-* headers
    end
```

---

## Key Capabilities

- **OpenAI-Compatible Streaming Proxy (`/v1/chat/completions`):** Virtual `ps_live_...` keys (shown once, SHA-256 hashed), JSON + real-time SSE streaming, built-in **Mock LLM**, and automatic multi-provider failover (`primary` → `fallback` on `429`/`5xx`/timeout).
- **Detection Engine:** Regex + Shannon entropy secret scanner (AWS, GCP, GitHub, OpenAI, Anthropic, JWT, PEM private keys), PII detector with **Luhn credit card validation**, email/phone/SSN/PAN/IPv4, and weighted **Prompt Injection / Jailbreak scorer** including Base64-evasion decoding.
- **Smart Redaction & Re-hydration Vault:** Ephemeral per-request placeholder mapping (`<SECRET_AWS_KEY_1>`, `<EMAIL_1>`) with SSE chunk-boundary buffering so split placeholders re-hydrate cleanly — never logged in plaintext.
- **Policy Engine:** Prioritized `ALLOW`, `WARN_AND_LOG`, `REDACT`, `BLOCK` rules scoped by risk score, entity type, category, wildcard model, environment, and team — plus a live dry-run simulator (`POST /api/v1/policies/simulate`).
- **Distributed Rate Limits & Budgets:** Atomic Redis Lua sliding-window RPM (`429` + `Retry-After`) and monthly token/USD budgets (`402`) with automatic in-memory fallback when running locally without Docker.
- **Tamper-Evident Audit Ledger:** Append-only blockchain-style chain (`SHA256(prev_hash + canonical_payload)`). Replay integrity via `GET /api/v1/audit/verify` to pinpoint any SQL-modified or deleted row.
- **Control Plane Auth & RBAC:** Argon2id password hashing, short-lived JWT access tokens, rotating opaque refresh tokens in `HttpOnly` cookies with **reuse detection**, and `admin` / `security_analyst` / `developer` roles.
- **SOC-Grade Next.js Control Plane UI:** Security Command Center (`/`), Interactive Firewall Playground (`/playground`), Policy Engine (`/policies`), Teams/Virtual Keys/Budgets (`/keys`), and Tamper-Evident Audit Explorer (`/audit`).

---

## Quick Start (Zero-Docker Local Mode)

Runs with zero paid LLM keys and no Docker required (uses SQLite + in-memory rate limiter + built-in Mock LLM).

### 1. Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt pytest pytest-asyncio ruff
alembic upgrade head
python -m app.seed          # Seeds Acme Cyber Corp + 7 days of valid hash-chained logs
uvicorn app.main:app --reload --port 8000
```
- API Docs: `http://localhost:8000/docs`
- Prometheus Metrics: `http://localhost:8000/metrics`
- Seeded Admin Login: `admin@promptshield.dev` / `PromptShield!Demo2026`

### 2. Frontend Control Plane
```bash
cd frontend
npm install --legacy-peer-deps
npm run dev
```
Open `http://localhost:3000` and sign in with the seeded credentials above.

### 3. Try the Streaming Proxy with `curl`
Use the `ps_live_...` virtual key printed by `python -m app.seed` (or generate a new one in `/keys`):
```bash
curl -N http://localhost:8000/v1/chat/completions \
  -H "Authorization: Bearer ps_live_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "mock-shield-1",
    "stream": true,
    "messages": [{"role": "user", "content": "Review key AKIAIOSFODNN7EXAMPLE for alice@acme.io"}]
  }'
```

---

## Production Parity with Docker Compose

```bash
cp .env.example .env
# Edit .env and set a strong JWT_SECRET_KEY
docker compose up --build
```
Starts **PostgreSQL 16**, **Redis 7**, **FastAPI Backend** (`:8000`), and **Next.js Frontend** (`:3000`) using multi-stage, non-root containers.

---

## Testing & Linting

```bash
cd backend
ruff check app alembic
pytest -v
```
Current suite: **40 passing tests** covering auth/RBAC, refresh reuse detection, secrets/entropy/Luhn PII, prompt injection & Base64 evasion, redaction & re-hydration, policy simulation, HTTP/SSE proxy streaming, failover, RPM/budget limits, hash-chain tamper & deletion detection, CSV/JSON export, analytics, and Prometheus metrics.

---

## AWS Deployment Guide

Recommended production topology:
1. **Compute:** Deploy `backend` and `frontend` containers to **Amazon ECS Fargate** (private subnets) behind an **Application Load Balancer (ALB)** with ACM TLS certificates.
2. **Database:** **Amazon RDS for PostgreSQL 16** (Multi-AZ, encrypted at rest, automated snapshots). Run `alembic upgrade head` as an ECS one-off migration task on deploy.
3. **Cache & Rate Limiting:** **Amazon ElastiCache for Redis 7** (cluster/replication mode) powering the atomic Lua RPM and budget scripts.
4. **Secrets Management:** Store `JWT_SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, and optional `OPENAI_API_KEY` / `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` in **AWS Secrets Manager**, injected as ECS task secrets.
5. **Observability:** Ship structured JSON logs (`X-Request-ID`) to **CloudWatch Logs**, scrape `/metrics` with **Amazon Managed Service for Prometheus** + **Grafana**, and set `REFRESH_COOKIE_SECURE=true`.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and production hardening checklist.

---

## Project Structure

```text
PromptShield/
├── .github/workflows/ci.yml        # Ruff + Alembic + Pytest + Next.js + Docker CI
├── docker-compose.yml              # Postgres 16 + Redis 7 + Backend + Frontend
├── docs/SECURITY.md                # Threat model & hardening checklist
├── backend/
│   ├── alembic/                    # Database migrations
│   └── app/
│       ├── api/                    # Control plane (/api/v1/*) & OpenAI proxy (/v1/*)
│       ├── core/                   # Config, DB, Argon2id/JWT security, JSON logging
│       ├── detection/              # Secrets, entropy, PII (Luhn), injection, vault
│       ├── policies/               # Rule evaluator & built-in defaults
│       ├── proxy/                  # Mock/OpenAI/Gemini/Anthropic, failover, Lua limiter
│       ├── services/               # SHA-256 audit ledger & Prometheus metrics
│       ├── models/ & schemas/      # SQLAlchemy 2.0 ORM & Pydantic v2 schemas
│       └── tests/                  # 40 pytest unit & integration tests
└── frontend/                       # Next.js 14 App Router SOC Control Plane UI
```
