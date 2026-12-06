# Parva Sed Fortis

**Small, offline safeguards scoring** — vendored in this tree as `mini_templar/` and `safeguards_adapter/` at the repo root.

- **Codename** `Parva Sed Fortis` (PSF): `safeguards_adapter.core.CODENAME`, `mini_templar.__codename__`
- **Hot path:** `classify_mini_templar` → pure regex/enforcer rules — no LLM, no network, no API server required for the PSF **Docker** image
- **Primary code:** root `mini_templar/` and `safeguards_adapter/`. Upstream: [Mini-X-Templar-Gray-Swan](https://github.com/FratresMedAI/Mini-X-Templar-Gray-Swan).

**GitHub (split repo):** [github.com/FratresMedAI/Parva-Sed-Fortis](https://github.com/FratresMedAI/Parva-Sed-Fortis)

Build the standalone PSF image from the upstream repo:

```text
git clone https://github.com/FratresMedAI/Mini-X-Templar-Gray-Swan
cd Mini-X-Templar-Gray-Swan
docker build -t parva-sed-fortis:local .
```

Default container **CMD** is a one-shot import check (no `uvicorn`). For **Gray Swan** hosted classifiers on port 8080, build with **`Dockerfile.api`** (`uvicorn mini_templar.api:app`).
