# Security

Please don't open a public issue for a security problem. Report it privately with
[GitHub's private vulnerability reporting](https://github.com/ThiruvarankanM/SafeBase/security/advisories/new).
You'll get a reply within a week.

Things worth reporting:
- SQL that destroys data but is rated LOW or MEDIUM (a classifier bypass)
- a way for an AI agent connected over MCP to approve or run a blocked query
- a way to reach the database through the proxy without the safety checks
- secrets from `safebase.yml` showing up in logs, alerts or the audit log

SafeBase is a safety net, not a replacement for backups or least-privilege database users.
