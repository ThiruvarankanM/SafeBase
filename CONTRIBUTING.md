# Contributing

Thanks for helping make databases harder to destroy. Small PRs are the easiest to review,
and issues labelled
[good first issue](https://github.com/ThiruvarankanM/SafeBase/labels/good%20first%20issue)
are a good place to start.

## Set up

Needs Go 1.22+. Postgres and Redis are only needed for the end-to-end tests.

```
git clone https://github.com/ThiruvarankanM/SafeBase && cd SafeBase
make build            # bin/safebase, bin/safebase-proxy, bin/safebase-mcp
make test             # unit tests, no database needed
make lint
```

End-to-end tests run a real driver through the proxy. Point them at any Postgres
(they create temporary tables only):

```
SAFEBASE_TEST_PG=postgres://postgres:secret@localhost:5432/postgres go test ./...
```

Try the classifier without any database:

```
go run ./cmd/safebase check "DELETE FROM users -- WHERE id = 1"
```

## Where things live

| you want to | look at |
|---|---|
| catch a new kind of dangerous SQL | `internal/parser/classifier.go`, add a case to `bypass_test.go` |
| change what happens at each risk level | `internal/proxy/handler.go` |
| fix the Postgres or MySQL wire protocol | `internal/proxy/postgres.go`, `internal/proxy/mysql.go` |
| change MCP tools for Claude / Cursor | `mcp/server.go`, `mcp/exec.go` |
| add a notification channel | `internal/approval/notifier.go` |
| change the approval dashboard | `dashboard/` (Next.js) |

## Pull requests

**Comment on the issue first** ("I'd like to take this"), so two people don't do the same
work. Wait for a reply before starting anything that isn't labelled good first issue.

- One change per PR, with a test that fails without it.
- `make lint` and `make test` pass, and `gofmt -l .` prints nothing.
- Keep code plain: short functions, no comments unless the logic needs one.
- SafeBase is a safety tool. When unsure, block: a false alarm is better than a lost table.

AI tools are welcome, but you own the PR: run the tests yourself, check every command you
put in docs actually works, and be ready to explain the change.

## Reporting bugs

Open an issue with the SQL (real data removed), your `safebase.yml` (secrets removed) and
what SafeBase printed. A query that should have been caught but wasn't is a security
problem: see [SECURITY.md](SECURITY.md).

By contributing you agree your work is released under the [MIT license](LICENSE) and that
you follow the [code of conduct](CODE_OF_CONDUCT.md).
