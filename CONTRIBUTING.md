# Contributing to PromptShield

Thank you for your interest in contributing to **PromptShield**! We welcome bug reports, security detection rules, provider adapters, UI improvements, and documentation updates.

## Development Setup

### Backend (Python 3.11+ / 3.12)
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt pytest pytest-asyncio ruff
alembic upgrade head
python -m app.seed
uvicorn app.main:app --reload --port 8000
```

### Frontend (Node.js 20+)
```bash
cd frontend
npm install --legacy-peer-deps
npm run dev
```

## Quality Checks (Required Before Opening a PR)

All pull requests must pass the CI checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
# Backend lint + migration smoke test + unit/integration tests
cd backend
ruff check app alembic
pytest -v

# Frontend type-check & production build
cd ../frontend
npm run build
```

## Guidelines
- **Never commit secrets** (`.env`, API keys, `.pem` files, or local `.db` files).
- **Security first:** Ensure detection/audit changes never log or persist raw unredacted secrets or PII.
- **Tests:** Add `pytest` coverage for new detection rules, policy conditions, or proxy behaviors.
- **Commit messages:** Use clear, conventional prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
