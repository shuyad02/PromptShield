# PromptShield Security Model & Hardening Checklist

## Threat Model & Mitigations

| Threat / Risk | OWASP LLM Mapping | PromptShield Mitigation |
| --- | --- | --- |
| API key / secret leakage in prompts | LLM02: Sensitive Information Disclosure | Regex + Shannon entropy scanner detects AWS/GCP/GitHub/OpenAI/Anthropic keys, JWTs, PEM keys; replaced with ephemeral placeholders before egress |
| Customer PII exposure | LLM02: Sensitive Information Disclosure | Email, phone, SSN, PAN, IPv4, and Luhn-validated credit card detection + smart redaction vault |
| Direct / indirect prompt injection | LLM01: Prompt Injection | Weighted multi-signal scorer (0–100) catching role overrides, jailbreaks, system-prompt exfil, delimiter spoofing, and Base64-obfuscated payloads |
| Cost abuse & denial-of-wallet | LLM10: Unbounded Consumption | Atomic Redis Lua sliding-window RPM limits (`429` + `Retry-After`) and monthly token/USD budgets (`402`) |
| Audit log tampering | Repudiation / Compliance | Append-only SHA-256 hash chain (`prev_hash` + canonical payload) with replay verifier (`GET /api/v1/audit/verify`) pinpointing modified/deleted rows |
| Control plane privilege escalation | Broken Access Control | Argon2id passwords, short-lived JWTs, rotating opaque refresh tokens with reuse detection, RBAC guards, and forced `developer` role when self-registering into an existing org |
| Secret leakage in application logs | Information Exposure | Redaction vault never logs raw values; audit entries store `redacted_prompt` only; structured JSON error envelopes suppress stack traces |

## Production Hardening Checklist

- [ ] Set a cryptographically random `JWT_SECRET_KEY` (at least 48 random bytes) via AWS Secrets Manager or equivalent.
- [ ] Set `APP_ENV=production`, `DEBUG=false`, and `REFRESH_COOKIE_SECURE=true` behind TLS/HTTPS.
- [ ] Configure `DATABASE_URL` to PostgreSQL 16 (RDS) with TLS (`sslmode=require`) and automated backups.
- [ ] Configure `REDIS_ENABLED=true` and `REDIS_URL` pointing to an authenticated ElastiCache Redis 7 cluster.
- [ ] Restrict `CORS_ORIGINS` strictly to your Control Plane domain(s).
- [ ] Store LLM provider keys (`OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`) strictly in a secrets manager — never in `.env` files committed to Git.
- [ ] Rotate virtual `ps_live_...` keys regularly and enforce least-privilege `allowed_models` and `allow_rehydration` flags per service.
- [ ] Run containers using the provided non-root Dockerfiles (`uid 10001` backend, `nextjs` frontend) with read-only root filesystems where possible.
- [ ] Scrape `/metrics` internally via Prometheus/Grafana and alert on spikes in `promptshield_threats_blocked_total` or `chain_valid == false`.
