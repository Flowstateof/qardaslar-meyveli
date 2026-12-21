# Qardaşlar Meyvəli

A full-stack inventory, credit-tracking (nisyə) and point-of-sale system built for a real, operating produce shop — not a tutorial project.

## Features

- **Nisyə (credit) tracking** — per-customer running balances, nothing is ever deleted (a wrong entry is reversed with a logged "ləğv" instead, so the full history always stays auditable).
- **Role-based access** — staff accounts with PIN login, admin vs cashier permissions.
- **Voice-to-text intake** — sales and stock entries can be dictated and transcribed (Whisper-based STT) instead of typed.
- **Telegram integration** — daily automated SQLite backups and store reports sent straight to the owner's phone.
- **Offline-first PWA frontend** — installable on a phone home screen, works as a store-floor app.

## Stack

- **Backend:** Python, FastAPI, SQLite (WAL mode)
- **Frontend:** vanilla JS, installable PWA (manifest + service worker)
- **Ops:** systemd watchdog + timers for health checks and scheduled reports (see `nezaret/`)

## Run locally

```bash
python server.py   # -> http://localhost:8790
```

Data, logs and backups are gitignored — this repo is source only; no customer or business data ships with it.
