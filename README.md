# PromptShield — Enterprise LLM Security Gateway & Shadow-AI Firewall

[![PromptShield CI](https://github.com/shuyad02/PromptShield/actions/workflows/ci.yml/badge.svg)](https://github.com/shuyad02/PromptShield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Contributions Welcome](https://img.shields.io/badge/Contributions-Welcome-cyan.svg)](CONTRIBUTING.md)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Vercel-00C7B7?style=flat&logo=vercel&logoColor=white)](https://prompt-shield-henna.vercel.app)

> **Live Demo:** [https://prompt-shield-henna.vercel.app](https://prompt-shield-henna.vercel.app) · **API Docs (Swagger):** [https://promptshield-api-jbqq.onrender.com/docs](https://promptshield-api-jbqq.onrender.com/docs)  
> **Seeded Admin Login:** `admin@promptshield.dev` / `PromptShield!Demo2026` *(Render free tier may take ~30s to wake on first request)*

PromptShield is an **OpenAI-compatible HTTP/SSE streaming reverse proxy** that sits between enterprise applications and external LLM providers (OpenAI, Gemini, Anthropic, or the built-in zero-cost Mock LLM). Every prompt and response passes through a low-latency inspection pipeline that blocks prompt injections, redacts secrets/PII *before* data leaves your organization (and safely re-hydrates authorized responses), enforces distributed RPM rate limits and monthly budgets via atomic Redis Lua scripts, routes across providers with automatic failover, and records tamper-evident SHA-256 hash-chained audit logs.

## Tech Stack

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-14-000000?style=for-the-badge&logo=next.js&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7_Lua-DC382D?style=for-the-badge&logo=redis&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-ECS_Fargate-232F3E?style=for-the-badge&logo=amazonwebservices&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-IaC-7B42BC?style=for-the-badge&logo=terraform&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)

---

## Control Plane UI

### Security Command Center (`/`)
![PromptShield Security Command Center](docs/screenshots/command-center.jpg)

### Interactive Firewall Playground (`/playground`)
![PromptShield Firewall Playground](docs/screenshots/firewall-playground.png)

### Tamper-Evident SHA-256 Audit Ledger (`/audit`)
![PromptShield Audit Ledger](docs/screenshots/audit-ledger.png)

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

## AWS Deployment Guide (Terraform IaC + GitHub OIDC CD)

This repository includes a complete, production-grade **Terraform stack** in [`infra/terraform/`](infra/terraform/) targeting `ap-northeast-1` (Tokyo) plus a **keyless GitHub Actions OIDC CD pipeline** in [`docs/deploy-aws.workflow.yml`](docs/deploy-aws.workflow.yml).

```mermaid
flowchart TB
    Users["Users / Enterprise Apps"] -->|"HTTPS / TLS"| ALB["Application Load Balancer\n(Public Subnets)"]
    GHA["GitHub Actions CI/CD\n(OIDC Federation - Zero Static Keys)"] -->|"Push Images"| ECR["Amazon ECR\n(Scan on Push, Immutable Tags)"]

    subgraph VPC["Dedicated AWS VPC (10.20.0.0/16)"]
        ALB -->|"/api/*, /v1/*, /metrics"| ECS_BE["ECS Fargate: Backend\n(FastAPI, Non-Root, 2+ Tasks)"]
        ALB -->|"/"| ECS_FE["ECS Fargate: Frontend\n(Next.js Standalone, 2+ Tasks)"]
        ECR -.->|"Pull"| ECS_BE
        ECR -.->|"Pull"| ECS_FE
        ECS_BE --> RDS[("RDS PostgreSQL 16\n(Multi-AZ, Encrypted)")]
        ECS_BE --> REDIS[("ElastiCache Redis 7\n(Lua Rate Limit & Cache)")]
        ECS_BE --> SM["AWS Secrets Manager\n(JWT, DB, Redis, LLM Keys)"]
        ECS_BE --> CW["CloudWatch Logs &\nContainer Insights"]
        ECS_FE --> CW
    end
```

### Provision with Terraform
```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
export TF_VAR_db_password="your-strong-db-password"
export TF_VAR_jwt_secret_key="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
terraform init
terraform plan
terraform apply
```

### Activate Automated CI/CD on GitHub
1. Copy [`docs/ci.workflow.yml`](docs/ci.workflow.yml) → `.github/workflows/ci.yml` (runs Ruff, Alembic, 43 pytest tests, Next.js build, and Docker builds).
2. Copy [`docs/deploy-aws.workflow.yml`](docs/deploy-aws.workflow.yml) → `.github/workflows/deploy-aws.yml` (builds images → pushes to Amazon ECR → triggers zero-downtime rolling ECS Fargate deploy via OIDC).
3. Add repository secrets `AWS_GITHUB_DEPLOY_ROLE_ARN` and `NEXT_PUBLIC_API_URL`.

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
