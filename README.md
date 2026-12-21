# GrantLock

**A lockfile for *who your AI agent stack runs as* — and a CI gate on changes to it.**

GrantLock records the identities an agent stack operates under — API keys, OAuth grants, service
accounts, MCP server secrets, CI tokens, cloud roles and their scopes — in a committed, reviewable
lockfile, `grantlock.json`. In CI, `grantlock check` recomputes the inventory from the repository and
classifies what changed *semantically*: a new identity in production, a scope added to an existing
one, a wildcard or admin grant, a long-lived key where federation is available, a grant nobody uses
any more. It never records secret values.

Surfaces read: **MCP configs** (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, …),
**GitHub Actions workflows**, **`.env` / `.env.example`**, **docker-compose**, **Kubernetes manifests**
(Secrets, ServiceAccounts, RBAC, workloads) and **Terraform** (IAM policies and roles, keys, provider
credentials, the compute that uses them).

> **Status: research prototype, published for evaluation.** The pre-registered acceptance gate on a
> sealed, independently written benchmark (GATE 2) **has not been passed**; the full gate history is
> below. Not published on PyPI. See [License](#license).

## Changes in v0.3.1

v0.3.1 is v0.3.0 (`2194ab7`) plus fixes to how the scanner handles malformed or hostile input, the
version 0.3.1, and the tests that cover them (36 more tests; 487 in this repository). The fixes come
from an adversarial audit of the GitHub Action that bundles this detector; they are recorded in the
development decision log as D-078 (not published). **Detection rules are unchanged**: on the
disclosed corpora and on the sealed holdouts v1 to v4, every output is byte-identical to 0.3.0 apart
from the version string, and every score is the same.

- **Exit code 3: internal error, no verdict.** Every command now exits 0 (no critical finding), 1
  (critical finding), 2 (usage or input error) or 3 (the detector could not judge this tree; a
  traceback and an `error: internal error ...` line go to stderr). Before, an unexpected exception
  exited 1, the same code as a critical finding. Output that fails the detector's own schema is also 3.
- **Malformed configuration no longer crashes the scan.** A value of a type the platform rejects (a
  number or string where a list or mapping belongs, an integer key, a name that is a list), and
  YAML or JSON nested too deeply are read as absent or reported as an unreadable file, as broken YAML
  already was. A Terraform string with an escape JSON cannot decode (`"\q"`) is kept as written.
  An empty name is shown as `(empty name)`; a Kubernetes object without a name is not read.
- **Lock and policy input.** A `grantlock.json` that is not UTF-8 or is nested too deeply, and a
  `grantlock.policy.json` nested too deeply, exit 2 with a message. The default `grantlock.json`
  and `grantlock.policy.json` are refused (exit 2) if they are symbolic links, and the lock if it is
  a directory; a path given with `--lockfile` or `--policy` is read as before. An error in
  `--previous-lock` names that option.
- **CODEOWNERS outside the tree.** A CODEOWNERS file whose real path is outside the repository
  (through a link) is not read; owners are then unknown, as with no CODEOWNERS file.
- **Production patterns.** A pattern in `production_patterns` that can backtrack exponentially (a
  back reference, or a repetition containing another repetition or an alternation, such as
  `(a|aa)+`) is refused with exit 2. The check is conservative: it also refuses some safe patterns
  such as `[a-z]+(-[a-z]+)*`; write those without the nesting (`[a-z-]+`). A policy that used such
  a pattern worked in 0.3.0 and exits 2 in 0.3.1.
- **SARIF and evidence locations.** The SARIF `artifactLocation.uri` is percent-encoded (RFC 3986),
  so a path with a space, `#`, `%`, `,`, `:` or a line break stays one location. In
  `grantlock-evidence.md` each location is a code span, so `|` or a backtick in a path no longer
  breaks the table row.
- **Version 0.3.1.** `generator.version` in every output reads `0.3.1`. Lockfiles written by
  earlier versions remain readable. Upgrading from 0.3.0 is expected to report nothing new, except
  where CODEOWNERS was a link out of the repository: owners are then unknown, which can report G4.
- **`SPEC.md`** gains the exit codes and the pattern rule (two lines); the corpora and the scoring
  harness are unchanged.

Limits that remain: a name longer than 512 characters still fails the output schema (exit 3 rather
than truncating it, since truncation could merge two identities); patterns that backtrack
polynomially (`.*a.*a.*`) are not refused; and with a dependency missing (`jsonschema`, PyYAML) the
import fails before the CLI starts, so that case still exits 1 with a traceback.

**This does not change the gate record. GATE 2 is still FAIL.**

## Changes in v0.3.0

v0.3.0 is v0.2.0 (`f275b23`) plus eight changes to detection rules in `grantlock/`, the version
0.3.0, and the tests that cover them. The rules are recorded in the development decision log as
D-062 to D-065 (fix round 3) and D-069 to D-072 (fix round 4); that part of the log is not
published, and this list is its summary. The corpora in `bench/`, the specification and the
scoring harness in this repository are unchanged.

- **Configuration values under credential-like names (D-062).** A host name (`cache:6379`,
  `db.internal`) or a URL without a password (`REDIS_URL=redis://cache:6379/0`) is no longer
  treated as a credential on any surface; fix round 2 had narrowed this for compose only. A
  webhook URL and a URL with a password still are. Cost: a lowercase value with a dot or a port
  under a credential-like name is not reported as G1.
- **MCP scope headers (D-063).** Literal scope headers of remote MCP servers (`X-MCP-Toolsets`
  and similar) are read as scopes: `all` is G3, a widening is G2.
- **Terraform nested literals (D-064).** Literal secrets inside object and list expressions,
  function calls such as `jsonencode(...)`, and `name` / `value` blocks are G1, judged by the
  `name`.
- **Kubernetes key files (D-065).** A credentials-file variable (`GOOGLE_APPLICATION_CREDENTIALS`,
  `*_KEY_FILE`) pointing into a Secret volume of the same container is tied to that Secret key,
  so a static key where federation is available is G6.
- **compose `command` / `entrypoint` (D-069) and Kubernetes container `args` / `command`
  (D-071).** A literal secret after a credential-like flag (`--api-token <value>`,
  `--token=<value>`) is G1. Kubernetes `$(VAR)` is a reference, not a literal.
- **Kubernetes ConfigMap (D-070).** A literal secret under a credential-like key in `data` is G1.
- **Stored OAuth client secrets (D-072).** A client secret (`AZURE_CLIENT_SECRET`, `client_secret`,
  and the static `client-secret` input of the cloud login actions) is long-lived wherever it is
  stored, so it can be G6 where federation is available. Delegated OAuth tokens, refresh tokens
  and client IDs stay rotating.
- **Version 0.3.0.** `generator.version` in every output reads `0.3.0`. Lockfiles written by
  0.1.0 and 0.2.0 remain readable.

### One-time findings when you upgrade

0.3.0 sees things 0.2.0 did not. Checking a `grantlock.json` written by 0.2.0 (or earlier) with
0.3.0 can therefore report findings once. Re-run `grantlock lock`, review the diff and commit it.

| Configuration | Reported once, on the first check with 0.3.0 | Afterwards |
|---|---|---|
| A literal secret on a compose `command` / `entrypoint` or a Kubernetes `args` / `command` line, or in a ConfigMap | G1 and G7 (introduced); G4 as well if no owner covers the file | G1 (unchanged) |
| A literal secret inside a nested Terraform expression or block | G1 and G7 (introduced) | G1 (unchanged) |
| A stored client secret (Secret, SealedSecret, `secrets.*CLIENT_SECRET`, a compose file secret, the static `client-secret` input) where federation is available | G6 (introduced) and drift `lifespan_changed` | G6 (unchanged) |
| The same without a federation context | drift `lifespan_changed` only | nothing |
| A Kubernetes Secret volume tied to a key-file variable | G7 and G8 (the identity is renamed `…/<secret>` → `…/<secret>.<key>`), and G6 where it applies | as for any identity |
| A remote MCP server whose scope header is already `all` | G3 (introduced) | as for any identity |

G7 is critical in production, and G3 is critical in production when newly introduced, so a CI
gate on `grantlock check` can fail once on the upgrade until the lock is re-made.

### How 0.3.0 was checked

The full test suite (455 tests) passes. Re-scoring the disclosed corpora (dev, dev-ext, holdouts
v1 and v2): no planted case that was detected before is missed now, and clean false positives
stay at 0. Outputs on dev, dev-ext and holdout v1 are byte-identical apart from the version
string; on holdout v2 the four misses left after fix round 2 (G1, G2, G3 and G6, one each) are
now found, so every class is 8/8. That is re-verification on seen corpora, not a gate result.

0.3.0 was then scored twice, each time once, on new sealed corpora pre-registered before they
were generated, against the same bar: clean false positives ≤ 5%; G2, G3 and G7 each ≥ 80% and
their mean ≥ 90%; G4, G5, G6 and G8 each ≥ 80%; G1 ≥ 80%; strict matching on class, file and
component.

- Holdout v3 (160 cases; rules D-062 to D-065 only): **failed**, because G1 recall was 7/10
  against 80%. Clean false positives 0/60; G6 9/10; the other classes 10/10.
- Holdout v4 (160 cases; the 0.3.0 rules): **passed**. Clean false positives 0/60 (95% upper
  bound 4.9%); G1 9/10; G7 9/10; G2, G3, G4, G5, G6 and G8 10/10 each.

Limits of this evidence: with 10 cases per class, 9/10 is consistent with a true recall as low as
about 61%, and G1 and G7 are each one case above the bar. Holdout v3 was written in the same
session that made the fixes; holdout v4 in a separate session of the same model family. Neither
comes from an independent author, so both are weaker evidence than holdouts v1 and v2. The v3 and
v4 corpora, their generators and scoring records are not published.

**This does not change the gate record. GATE 2 is still FAIL.** GATE 2 was decided on holdout v2,
which has since been seen; the v4 result is a pass of a later pre-registered bar, not a GATE 2
pass.

## Changes in v0.2.0

v0.2.0 is v1 (`f454046`) plus three changes to `grantlock/` and the tests that cover them. The
corpora, the specification and the scoring harness are unchanged.

- **E-1: GitHub Actions `permissions:` keys.** The key table now holds the 17 keys in GitHub's
  workflow syntax documentation as of 2026-12-05 (`surfaces@2026-12`). It adds `artifact-metadata`,
  `attestations`, `code-quality`, `copilot-requests` and `vulnerability-alerts`, and drops
  `repository-projects`. `read-all` / `write-all` expand only to the levels each key accepts
  (`id-token` and `copilot-requests` are write-only, `vulnerability-alerts` is read-only), so
  `read-all` expands to 15 scopes and `write-all` to 17. An explicit `permissions:` mapping is
  recorded by key name as written, as before. `SPEC.md` is not changed by this release and still
  lists v1's 13 keys. If your `grantlock.json` was written by v1 and records a `read-all` /
  `write-all` expansion, `check` reports the new keys as G2: re-run `grantlock lock` and review the
  diff.
- **E-2: version 0.2.0.** `grantlock.__version__` and the package version move from 0.1.0 to
  0.2.0, so `generator.version` in every output reads `0.2.0`. Lockfiles written by 0.1.0 remain
  readable (only `schema_version` is checked).
- **E-3: schema `$id`.** The `$id` of the five JSON Schemas changes from
  `urn:grantlock:schema:<type>:1.0` to `https://example.invalid/grantlock/schema/<type>/1.0`
  (`example.invalid` is a reserved name; every `$ref` resolves inside the schema and nothing is
  fetched). This also fixes a v1 bug: v1 declares `jsonschema>=4.17`, but with jsonschema 4.17.x
  installed its nested `$defs` references do not resolve (`RefResolutionError: unknown url type:
  ''`). `scan`, `lock`, `check` and `evidence` validate their documents against these schemas, so
  v1 can fail in such an environment. jsonschema 4.17.3 was confirmed to fail and 4.25.1 to work.

How the changes were checked: the full test suite (399 tests) passes with jsonschema 4.25.1 and
with 4.17.3. Re-scoring the disclosed corpora (dev, dev-ext, holdouts v1 and v2) reproduces the
counts recorded after fix round 2. The only output differences are the scope lists of `read-all` /
`write-all` entries and of the G2 findings on them (their scopes and message text). E-3 changes no
output: JSON output is byte-identical before and after it, and between jsonschema 4.25.1 and
4.17.3.

**This does not change the gate record. GATE 2 is still FAIL.** The re-scoring above is a
regression check on corpora that have already been seen, not a gate result; passing GATE 2 still
requires a new sealed holdout. The gate history below is unchanged.

## What is recorded — and what never is

The lockfile, findings, SARIF and evidence pack contain only variable / secret names, providers, the
storage class (`vault_ref`, `env`, `inline`, `federated`), lifespans, normalized scopes, owners and,
for inline literals, a *format class* from a fixed table (e.g. `openai_key` with prefix `sk-`). No
secret values, no slices of values, no hashes of values. `.env` files are read for names only;
Kubernetes Secret `data` is never base64-decoded; Terraform literals are classified and discarded.
The scanning core makes no network calls.

## Quick start

Requires Python ≥ 3.10 (dependencies: PyYAML, jsonschema). Install from a checkout:

```bash
pip install -e .
grantlock lock                      # writes grantlock.json — review it and commit it
# ... change an MCP config, a workflow, a manifest ...
grantlock check                     # exit 1 on a critical finding, 0 otherwise, 2 on bad input, 3 on an internal error
grantlock check --format sarif --output grantlock.sarif
grantlock evidence --output-dir evidence/ [--previous-lock prev-grantlock.json]
grantlock scan                      # print the identity inventory as JSON
```

`check` never modifies `grantlock.json`. To accept a change in grants, a human runs `grantlock lock`
and commits the lockfile diff — that diff is the review surface. `grantlock evidence` writes an audit
pack (JSON + Markdown) with a *suggestive* mapping of finding classes to NIST SP 800-53 IA-5 / AC-6
and SOC 2 CC6.1 / CC6.6; it is not a compliance attestation.

## Finding classes

| Class | Meaning | Default severity |
|---|---|---|
| G1 | Inline secret value in configuration | warning |
| G2 | Scope / permission added to an existing identity | critical in production, else warning |
| G3 | Wildcard or admin-level grant (`write-all`, `*`, admin/owner roles) | critical in production when newly introduced, else warning |
| G4 | Identity without an owner (no CODEOWNERS entry / declared owner) | warning |
| G5 | One identity shared by multiple components | warning |
| G6 | Long-lived static key where federation / short-lived credentials exist | warning |
| G7 | New identity not declared in `grantlock.json` | critical in production, else warning |
| G8 | Dormant grant: a locked identity no component uses any more | warning |

"Production" is a deterministic naming heuristic (environment names, hosts, roles, components matching
`prod|production|prd|live`); the evidence is included in every finding. Severities and patterns can be
overridden in `grantlock.policy.json` (a pattern that can backtrack exponentially is refused; see
"Changes in v0.3.1").

## GrantBench results

GrantBench is a set of small repository snapshots with planted risks (`planted`), least-privilege
repositories (`clean`) and before/after pairs (`diff_pair`). Recall is per planted case with strict
matching on class, file and component.

### Development corpora (written by the same author as the detector)

| Corpus | G1–G8 recall | Clean false positives | Diff accuracy |
|---|---|---|---|
| `dev` (frozen, 120 cases) | 10/10 for every class | 0/24 | 16/16 |
| `dev-ext` (compose / Kubernetes / Terraform, 68 cases) | 6/6 for every class | 0/12 | 8/8 |

These are consistency checks: the generator and the detector share an author and a specification.
They are not evidence of performance on configurations written by someone else.

### Gate history (sealed holdouts written by independent authors)

Pre-registered bar (GATE 2): recall on G2, G3 and G7 each ≥ 80% and their mean ≥ 90%, and clean
false positives ≤ 5%.

| Step | Corpus | Result | Outcome |
|---|---|---|---|
| Gate attempt 1 | Sealed holdout v1 (independent author) | G2 6/7, G3 5/7, G7 8/8 (mean 85.7%); clean false positives 0/16 | **Fail** (recall) |
| Fix round 1 | — | Four blind spots fixed (unbound Kubernetes roles, Terraform provider credentials, declaration-side static keys in Kubernetes, Terraform `var.*` references) | — |
| Gate attempt 2 | Sealed holdout v2 (second independent author) | G2 7/8, G3 7/8, G7 8/8 (mean 91.7%, recall within the bar); G1 6/8 (one case was a detector exception); clean false positives 5/16 | **Fail** (false positives) |
| Fix round 2 | — | The single compose rule behind all five false positives was narrowed, and a format-table / schema mismatch behind the exception was fixed | — |
| Re-verification (not a gate) | Holdout v2, now disclosed | Clean false positives 0/16, G1 7/8, diff 8/8; G2, G3, G7 unchanged | not a pass |

Later sealed corpora for 0.3.0 (pre-registered, same bar plus per-class floors for G1, G4, G5, G6
and G8; **not written by independent authors**; not GATE 2):

| Step | Corpus | Result | Outcome |
|---|---|---|---|
| Fix round 3 | — | Four rules changed (D-062 to D-065) | — |
| Holdout v3 | Sealed, written in the session that made the fixes | G1 7/10, G6 9/10, other classes 10/10; clean false positives 0/60 | **Fail** (G1) |
| Fix round 4 | — | Four rules changed (D-069 to D-072) | — |
| Holdout v4 | Sealed, written in a separate session of the same model family | G1 9/10, G7 9/10, other classes 10/10; clean false positives 0/60 | Pass (small margins; see "Changes in v0.3.0") |

**The pre-registered GATE 2 has not been passed.** Holdouts v1 and v2 have both been seen after
scoring, so results on them are re-verification only. Passing would require a new sealed holdout.
Details: [`reports/phase2.md`](reports/phase2.md), [`reports/phase2-fix.md`](reports/phase2-fix.md),
[`reports/phase2-fix2.md`](reports/phase2-fix2.md), and the decision log in [`DECISIONS.md`](DECISIONS.md).

### Real repositories

A false-positive probe on three public repositories (`NagaYu/caplock`, `modelcontextprotocol/servers`,
`github/github-mcp-server`) produced 87 findings, all reviewed by hand: 56 valid, 19 false positives,
12 undecided. None of the three contains compose, Kubernetes or Terraform files.

## Baselines: value scanners vs. value-free classes

gitleaks 8.30.1 and trufflehog 3.99.8 were run offline on the same snapshots
(`--redact` / `--no-verification --no-update`).

| Corpus | gitleaks G1 | trufflehog G1 | G2–G8 (both) |
|---|---|---|---|
| `dev` | 6/10 | 7/10 | 0/10 per class |
| `dev-ext` | 5/6 | 6/6 | 0 |
| Holdout v2 | 5/8 | 5/8 | 0 |

Secret scanners answer "is there a secret value in this file?". Classes G2–G8 — a scope added, an admin
role, an owner removed, a key shared, a federated role swapped for a static key, an identity that
appears or goes dormant — contain no secret value, so value scanners structurally cannot see them. On
G1 the comparison depends on how faithfully dummy secrets mimic real formats; the `dev` dummies were
prefix-only imitations, which disadvantages the baselines.

## Known limitations

The four limitations listed for v0.2.0 (nested Terraform literals, MCP scope headers, Kubernetes
key files from Secret volumes, MCP configuration values under credential-like names) are
addressed in v0.3.0. What remains known:

- A credential whose name is not on GrantLock's list (for example Redis `--requirepass` with a
  plain password, or a variable named `*_SDK_KEY`) is not detected unless the value has a known
  shape. Holdout v4 missed one G1 and one G7 case this way.
- Shell script bodies (`sh -c "..."`, compose `healthcheck.test`) and files embedded in a
  ConfigMap (`app.properties: |`) are not read. Services that read a ConfigMap are not tied to it
  (no G5 / G6 through a ConfigMap).
- A lowercase value with a dot or a port under a credential-like name is treated as a
  configuration value, not a secret (D-062).
- Helm templates and other manifests that are not valid YAML are not read.
- The false-positive rate on real repositories has not been measured for 0.3.0 or 0.3.1 (0.3.1
  does not change detection rules).

## Repository layout

`grantlock/` scanner, lockfile, diff engine, CLI · `grantbench/` corpus generators and scoring harness ·
`bench/dev`, `bench/dev-frozen` (frozen copy used for regression), `bench/dev-ext` · `tests/` ·
`SPEC.md`, `DECISIONS.md`, `STATUS.md`, `reports/`. Sealed holdout corpora are not included.

## License

Copyright © 2026 NagaYu. **All Rights Reserved.** This repository is published for evaluation only; no
license to use, copy, modify or distribute it is granted. See [LICENSE](LICENSE). For licensing or
transfer inquiries, please use the contact form at https://nagayu-portfolio.nagayu.workers.dev/en.
