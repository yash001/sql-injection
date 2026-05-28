# SQL Injection Lab — React + Flask + MySQL

A complete three-tier demonstration project for a cybersecurity course. It contains:

| File              | Tier           | Role                                                            |
| ----------------- | -------------- | --------------------------------------------------------------- |
| `App.jsx`         | React (UI)     | "Forensic dossier" interactive demo with a live attack console  |
| `app.py`          | Flask (logic)  | Vulnerable + parameterised endpoints, side by side              |
| `schema.sql`      | MySQL (data)   | Tables, seed data, dedicated lab user with least privilege      |
| `requirements.txt`| —              | Python dependencies                                             |

> **Ethics & scope.** Every endpoint is intentionally vulnerable. Run only on
> `127.0.0.1`. Do not deploy. Do not expose to a network. Unauthorised SQL
> injection is prosecutable under most national computer-misuse laws
> (India's IT Act 2000, UK Computer Misuse Act, US CFAA).

---

## 1. Prerequisites

- Python 3.10+
- MySQL 8.x running locally
- Node 18+ (only if you want to run the React UI as a real Vite app — the included `App.jsx` also runs as a standalone Claude artifact and needs no toolchain to view).

## 2. Database

```bash
mysql -u root -p < schema.sql
```

This creates the `sqli_lab` database with three tables (`users`, `api_keys`, `audit`), seed data, and a dedicated `sqli_lab` user.

Verify:
```bash
mysql -u sqli_lab -p sqli_lab -e "SELECT username, role FROM users;"
```

## 3. Backend

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Server listens on `http://127.0.0.1:5000`. Endpoints:

| Method | Path                  | Behaviour            |
| ------ | --------------------- | -------------------- |
| GET    | `/api/health`         | DB connectivity check |
| POST   | `/api/vuln/login`     | **Vulnerable** login (f-string SQL) |
| POST   | `/api/secure/login`   | Parameterised login |
| GET    | `/api/db/inspect`     | Read-only peek at the lab data |

## 4. Frontend

You have two options.

**Option A — Use the React artifact in this Claude conversation.** It is fully self-contained: the SQL "executor" simulates the MySQL responses in JavaScript so you can demo the entire flow without running the Flask backend at all. Useful for presentations.

**Option B — Run it as a real Vite app pointed at the Flask backend.**

```bash
npm create vite@latest sqli-frontend -- --template react
cd sqli-frontend
npm install lucide-react
# replace src/App.jsx with the App.jsx from this project
npm run dev
```

Then edit the `run()` function in `App.jsx` to `fetch()` the real Flask endpoints instead of calling the in-memory `executeLogin` / `executeSearch` simulators:

```jsx
const run = async () => {
  const endpoint = `/api/${mode === "vulnerable" ? "vuln" : "secure"}/${tab}`;
  const payload  = tab === "login"
    ? { username, password }
    : { term };
  const res = await fetch(`http://127.0.0.1:5000${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  setResult(await res.json());
};
```

---

## 5. Reproducing each attack against the real backend

With the Flask app running, every attack can be replayed with `curl`. Compare the responses against `/vuln/*` and `/secure/*`.

### 5.1 Authentication bypass

```bash
curl -s -X POST http://127.0.0.1:5000/api/vuln/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin'\'' --","password":"anything"}'
```
→ returns `{"ok": true, "row": {"id": 1, "username": "admin", "role": "admin"}}`

```bash
curl -s -X POST http://127.0.0.1:5000/api/secure/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin'\'' --","password":"anything"}'
```
→ returns `{"ok": false}`



## 6. The four attack classes

1. **Authentication bypass.** Closing quote + `--` truncates the password check. Net result: log in as any user without the password.
2. **UNION-based extraction.** Append `UNION SELECT …` after a balanced column count to dump any table the DB user can read — including tables the endpoint never queries.
3. **Blind boolean / time-based.** When no data echoes back, ask yes/no questions one bit at a time. The boolean variant reads the response state; the time-based variant reads response latency via `SLEEP()`.
4. **Stacked queries & second-order.** With drivers that allow multi-statements, append `; DROP TABLE …` to perform destructive actions. Second-order injection stores a malicious value safely on one request, then detonates it when concatenated into SQL by a different code path later.

## 7. The fix

Parameterised queries fix the root cause. The driver sends the SQL template and the values over separate paths; the database parses the template once, then binds values into the prepared plan as raw data. Attacker apostrophes become byte `0x27` inside a string value — they cannot terminate anything because the parser has already finished.

```python
# Vulnerable — DO NOT SHIP
cur.execute(f"SELECT * FROM users WHERE username='{u}' AND password='{p}'")

# Parameterised — SHIP THIS
cur.execute("SELECT * FROM users WHERE username=%s AND password=%s", (u, p))
```

Bind handles **values**, not **identifiers**. Table/column/`ORDER BY` choices must be validated against a hard-coded allowlist.

## 8. Defence in depth

| Layer            | Control                                                                  |
| ---------------- | ------------------------------------------------------------------------ |
| Code             | Parameterised queries; ORM (SQLAlchemy); Bandit/Semgrep in CI            |
| Database         | Per-app least-privilege accounts; disable `LOAD_FILE`, multi-statements  |
| Runtime          | WAF (ModSecurity + OWASP CRS); MySQL audit plugin → SIEM; egress alerts  |
| Input            | Pydantic/marshmallow schemas; type/length/format validation              |
| Process          | SAST + DAST in CI; pen-tests; code review checklist                      |
| Error handling   | No DB errors to clients; generic 500 + server-side correlation ID        |

Parameterisation is the only layer that removes the bug. Every other layer limits damage when the primary control is missed.
