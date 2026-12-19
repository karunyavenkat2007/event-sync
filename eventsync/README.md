# EventSync – Live Workshop Check-In (Flask)

## Run in VS Code
```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (Mac/Linux: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env          # Mac/Linux: cp .env.example .env  (then set SECRET_KEY)
flask --app app run --debug     # or: python app.py
```
Open http://127.0.0.1:5000. Demo accounts (synthetic): organizer/organizer123,
checker/checker123, alice/alice123!, bob/bob12345, carol/carol123.
Reset demo data: `flask --app app reset-db`. Tests: `pytest -q`.

## Two-browser demo (CP-4)
1. Browser A (normal): log in as **checker** → Live dashboard.
2. Browser B (incognito): log in as **alice** → register → "Get check-in code".
3. Browser A: Check-in kiosk → enter code → dashboard updates within 2 s.
4. Stop the server briefly: dashboard shows "Disconnected – data may be stale".
5. Re-enter the same code (or from a 2nd kiosk): "already checked in", count stays 1.

## Design notes
- Live updates: polling `/api/summary` every 2 s; page shows last successful update + stale state.
- Double-count protection: `UNIQUE(checkin.registration_id)` + a lock + idempotent handler.
- Tokens: 8 chars, 60 s TTL, stored hashed. Roles enforced server-side; CSRF on all forms/API.
- Audit table logs actor, time, old/new state and result for every action.
- Tables are created with `db.create_all()`; add Flask-Migrate if your mentor requires migrations.
- The in-process lock suits one server process; with several workers use PostgreSQL row locks.
