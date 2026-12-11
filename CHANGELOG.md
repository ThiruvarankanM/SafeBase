# Changelog

## 0.3.1 — 2026-12-12

### Fixed
- MySQL 8 default login (`caching_sha2_password`) now works through the proxy, including the `mysql` CLI.
- MySQL prepared statements, multi-result queries and empty results are relayed correctly.

### Added
- Benchmarks: the proxy adds about 0.02 ms per query; the README shows how to run them.

## 0.3.0 — 2026-12-12

### Added
- GitHub Action: `uses: ThiruvarankanM/SafeBase@v0` fails a PR when a migration has CRITICAL SQL.
- `safebase check` accepts `.sql` files and rates each statement on its own.

### Fixed
- `safebase version` shows the real version when installed with `go install`.

## 0.2.2 — 2026-12-12

### Fixed
- Releases now include the `safebase` CLI binary, so `install.sh` works again.

## 0.2.1 — 2026-12-11

### Fixed
- Docker image build (it used an older Go than go.mod requires).

## 0.2.0 — 2026-12-11

### Added
- `safebase check`: rate SQL from the command line, or pipe a migration file in. Exits 1 on
  anything CRITICAL, so it works as a CI gate.
- MCP `safebase_query` now runs allowed queries and returns the rows.
- End-to-end proxy test with a real driver, run in CI against Postgres 16.
- `REDIS_URL` support, so the Docker setup reaches its Redis container.
- MIT license, contributing guide, security policy, issue and PR templates.

### Fixed
- Postgres logins with SCRAM passwords (the default since Postgres 14) hung forever.
- Parameterized queries (pgx, JDBC, node-postgres with params) deadlocked in the proxy.
- Classifier bypasses: a WHERE inside a comment or string, a leading comment, a second
  statement after `;`, and DELETE/UPDATE inside a CTE were all rated too low.
- An AI agent could approve its own queries through the MCP `safebase_approve` tool.
- Shadow execution failed with SCRAM passwords, and `...; COMMIT` could commit on the
  shadow database.
- `go install` failed because the module path didn't match the repository.
- IPv6 database hosts.

## 0.1.0 — 2026-04-11

First release: Postgres and MySQL proxy, risk classifier, approval queue with Slack alerts
and dashboard, audit log, shadow execution, MCP server, Docker setup and install script.
