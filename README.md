<div align="center">

<img src="docs/logo.png" alt="SafeBase logo" width="120">

# SafeBase

**Catch dangerous SQL before it reaches your database.**

A tiny proxy that sits between your app (or your AI agent) and Postgres/MySQL.<br>
Safe queries pass straight through. `DROP TABLE` waits for a human.

[![CI](https://github.com/ThiruvarankanM/SafeBase/actions/workflows/ci.yml/badge.svg)](https://github.com/ThiruvarankanM/SafeBase/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ThiruvarankanM/SafeBase)](https://github.com/ThiruvarankanM/SafeBase/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/ThiruvarankanM/SafeBase)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<img src="docs/demo.gif" alt="SafeBase rating queries and holding a DROP TABLE until a human cancels it" width="820">

**[▶ Watch the 90-second demo on YouTube](https://youtu.be/tgs0F4XOiPk)**

</div>

## Why

There's no undo for `DELETE FROM users` with a forgotten `WHERE`. And AI agents now hold database credentials. They are fast, confident and sometimes wrong.

SafeBase reads every query before the database does. Think of it as a bouncer at the door: regulars walk in, and anything that could wreck the place gets held until someone with authority says yes.

## Try it in 10 seconds

No database needed. Just rate some SQL:

```bash
go install github.com/ThiruvarankanM/SafeBase/cmd/safebase@latest

safebase check "SELECT * FROM users" "DELETE FROM users -- WHERE id = 7"
```

```
LOW       SELECT * FROM users
          Read-only query
CRITICAL  DELETE FROM users -- WHERE id = 7
          DELETE without WHERE clause — will delete all rows in table
```

It isn't fooled by comments, string literals, stacked statements (`SELECT 1; DROP TABLE x`) or writes hidden inside CTEs.

## Guard a live database

Run the proxy in front of your database, then change only the port in your connection string:

```bash
docker compose up -d     # proxy + Redis + dashboard
```

```diff
- DATABASE_URL=postgres://app:pass@localhost:5432/shop
+ DATABASE_URL=postgres://app:pass@localhost:5433/shop
```

| Risk | Examples | What happens |
|---|---|---|
| **LOW** | `SELECT`, `INSERT` | Passes through instantly |
| **MEDIUM** | `DELETE … WHERE id = 5`, `UPDATE … WHERE` | Held for approval (set `risk.medium: allow` to let it through) |
| **CRITICAL** | `DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE` | Held until a human approves it |

A held query waits while someone approves or cancels it in the dashboard (`localhost:3000`) or from a Slack alert. If nobody answers in `approval.timeout_seconds` (default 60), the query is **blocked**, not run. When unsure, SafeBase blocks.

It works with any normal driver: psql, pgx, psycopg, node-postgres, ORMs. It supports SCRAM passwords, parameterized queries and transactions, and a blocked query doesn't break the connection.

## AI agents (MCP)

`safebase-mcp` gives Claude, Cursor and other MCP clients a guarded way to query your database:

| Tool | What it does |
|---|---|
| `safebase_query` | Runs SQL if it's safe; otherwise queues it for a human |
| `safebase_classify` | Rates SQL without running it |
| `safebase_pending` | Lists queries waiting for approval |
| `safebase_cancel` | Cancels a pending query |

There is deliberately **no approve tool**. An agent can't approve its own `DROP TABLE`; only a person can, from the dashboard or Slack. AI-agent connections can never run destructive statements.

Cursor setup (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "safebase": {
      "command": "safebase-mcp",
      "args": ["--config", "/path/to/safebase.yml"]
    }
  }
}
```

The install script adds this to Claude Desktop for you on macOS.

## Gate migrations in CI

Add one step to any GitHub workflow. The build fails if a migration has a CRITICAL statement, and the job summary shows which one:

```yaml
- uses: actions/checkout@v4
- uses: ThiruvarankanM/SafeBase@v0
  with:
    files: migrations/**/*.sql
```

Or run it anywhere. It exits with code 1 on anything CRITICAL:

```bash
safebase check migrations/*.sql
```

```
migrations/002_cleanup.sql
MEDIUM    UPDATE users SET age = 0 WHERE age IS NULL
          UPDATE with WHERE clause
CRITICAL  DELETE FROM sessions
          DELETE without WHERE clause — will delete all rows in table
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/ThiruvarankanM/SafeBase/main/install.sh | sh
```

This installs `safebase`, `safebase-proxy` and `safebase-mcp` and writes a starter `safebase.yml`. You can also grab binaries from [Releases](https://github.com/ThiruvarankanM/SafeBase/releases) or build them with `make build`.

## Also included

- **Shadow run**: runs a write on a copy of your database inside a rolled-back transaction, so the approver sees "DELETE 4,812" before deciding
- **Audit log**: append-only JSON log of every query, decision and approver
- **Production mode**: `environment: production` escalates every write to at least MEDIUM
- **Metrics**: Prometheus `/metrics` and `/health` on port 9090
- **TLS** for client connections to the proxy

## How it works

```
app / agent ──► SafeBase proxy ──► Postgres / MySQL
                     │
             classify the SQL ── LOW ──► forward
                     │
               MEDIUM / CRITICAL
                     ▼
      Redis approval queue ◄── dashboard / Slack (a human)
```

The proxy speaks the Postgres and MySQL wire protocols, so your app thinks it's talking to the real database. Rules live in [`internal/parser`](internal/parser).

## Performance

SafeBase adds about **0.02 ms per query**. Measured on a laptop (Apple M-series) against a local Postgres:

| | Direct | Through SafeBase |
|---|---|---|
| `SELECT 1` | 0.021 ms | 0.045 ms |
| Query with a parameter | 0.021 ms | 0.046 ms |

Rating one query takes about 8 µs. Run it yourself:

```bash
go test ./internal/parser -bench Classify
SAFEBASE_TEST_PG=postgres://... go test ./internal/proxy -run x -bench Proxy
```

## Known limits

- MySQL connections between your app and the proxy are plain text (no TLS yet). Postgres supports TLS.
- Roles (`dba`, `developer`, `ai_agent`) come from the `safebase-role` startup parameter, which not every driver can send.
- Email alerts are in the config but not built yet. Slack works.
- Classification uses careful pattern rules, not a full SQL parser. If you find a dangerous query that gets rated LOW, please [report it privately](SECURITY.md).

## Contributing

New rules, bypass test cases, drivers and docs are all welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and look for [`good first issue`](https://github.com/ThiruvarankanM/SafeBase/labels/good%20first%20issue).

## License

[MIT](LICENSE)
