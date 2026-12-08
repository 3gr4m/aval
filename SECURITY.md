# Security policy

Aval sits between AI agents and the actions they want to take, so we take reports seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through
GitHub Security Advisories: on this repository, open **Security → Report a vulnerability**.

Include what you can: affected version or commit, a description of the issue and its impact, and
steps or a proof of concept to reproduce it. We will acknowledge the report, keep you informed while
we work on a fix, and credit you in the advisory unless you prefer otherwise.

## Scope

In scope: the server (`src/server`), the shared core (`src/core`), and the PWA (`src/web`). Particularly interesting are anything that lets an approval or a receipt cover a
different action than the one shown to the approver, signature or receipt forgery, bypassing the
internal-host or per-client policy checks, and cross-account access.

Out of scope: vulnerabilities in a specific deployment's infrastructure (reverse proxy, identity
provider, database) that are not caused by Aval, and issues that require a compromised approver
device.

## Supported versions

Only the latest commit on the default branch receives security fixes.
