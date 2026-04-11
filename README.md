# SafeBase

**SafeBase stops your database from getting accidentally destroyed.**

It sits between your app and your database. You change one line — your connection string — and every dangerous query gets caught before it runs.

---

## The Problem

Every day, databases get wiped by accident.

- A developer runs `DELETE FROM users` without a WHERE clause
- An AI agent (Claude, Cursor, Copilot) executes `DROP TABLE` without understanding what it does
- Someone runs a migration on production thinking it's dev

There's no undo button. The data is gone.

---

## How SafeBase Fixes It

```
Before:   Your App  →  Database
After:    Your App  →  SafeBase  →  Database
```

SafeBase reads every query before it reaches your database. Depending on how dangerous it is:

| Risk | Example | What happens |
|---|---|---|
| Low | `SELECT *`, `INSERT` | Passes through instantly |
| Medium | `DELETE WHERE id = 5` | Slack alert sent, 60 seconds to cancel |
| Critical | `DROP TABLE`, `DELETE` without WHERE | Blocked — needs a human to approve |
| AI Agent | Any write | Always needs human approval |

---

## Setup in 2 Steps

**Step 1 — Start SafeBase**

```bash
docker compose up -d
```

**Step 2 — Change your connection string**

```bash
# Before
DATABASE_URL=postgresql://user:pass@your-db:5432/mydb

# After (just change the host and port)
DATABASE_URL=postgresql://user:pass@localhost:5433/mydb
```

That's it. Your app works exactly the same. SafeBase handles everything in the background.

---

## What You Get

- **Approval dashboard** — open `http://localhost:3000` to approve or cancel pending queries
- **Slack alerts** — get notified before anything dangerous runs
- **Audit log** — every write operation is logged forever, tamper-proof
- **Shadow execution** — run the query on a copy first, see exactly how many rows it will affect
- **AI agent protection** — Claude, Cursor, Copilot get read-only access by default
- **MCP server** — plug SafeBase directly into Claude Desktop or Cursor as an MCP server
- **Metrics** — Prometheus-compatible endpoint at `http://localhost:9090/metrics`
- **TLS** — encrypted connections supported (configure cert/key in `safebase.yml`)

---

## For AI Tools (Claude / Cursor)

Add SafeBase as an MCP server and every database query from your AI tools automatically goes through SafeBase — no extra setup needed.

```bash
make mcp-config   # prints the exact config snippet to add
```

---

## User Roles

| Role | What they can do |
|---|---|
| `dba` | Approve anything, full access |
| `developer` | Read + safe writes |
| `ai_agent` | Read-only — all writes need approval |
| `auditor` | View audit logs only |

---

## Configuration

Edit `safebase.yml` to point to your real database and configure notifications:

```yaml
database:
  host: your-real-database-host
  postgres_port: 5432

notifications:
  slack:
    enabled: true
    webhook_url: https://hooks.slack.com/your-webhook

environment: production   # changes risk behavior for prod vs dev
```

---

## Running Locally (without Docker)

```bash
# Install Go 1.22+, then:
make build        # build the proxy and MCP server
make run-proxy    # start the proxy
make run-dashboard  # start the dashboard (needs Node.js)
```

---

## Project Layout

```
cmd/proxy/       → proxy server entry point
cmd/mcp/         → MCP server entry point
internal/
  config/        → reads safebase.yml
  parser/        → figures out if a query is dangerous
  proxy/         → intercepts PostgreSQL + MySQL traffic
  approval/      → holds queries for human review (via Redis)
  audit/         → writes tamper-proof logs
  auth/          → manages roles and permissions
mcp/             → MCP server (for Claude/Cursor integration)
dashboard/       → approval UI (Next.js)
```
