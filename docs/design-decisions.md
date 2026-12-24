---
title: Design decisions
weight: 12
---

Each decision below says what was chosen, why, and what it means for you as a user.

## Read-only, never secret values

**Decision:** Mitch never writes to Vault and never reads secret data. It lists paths and reads metadata only.
**Impact:** You can give Mitch a narrowly scoped token. Secret counts come from listing paths, which takes one request per folder, so large Vaults take longer to scan.

## KV secrets are counted, not named

**Decision:** Mitch counts secrets and folders in every KV v1 and v2 mount by listing key names, one request at a time. It records only the counts per mount, never key or folder names. The policy that allows this, `mitch-scanner-kv`, names each mount exactly instead of using a wildcard. Counting is on by default; `--kv=false` turns it off.
**Impact:** Folder names, which can reveal what a Vault holds, stay out of the inventory and logs. For the same reason, policy findings never suggest replacing a glob with the exact folders in use. You run `mitch policy --kv2-mount <mount>` for your KV mounts and update the policy when you add one. Until you do, the scan exits with code 5 and names the command to run.

## KV secret age is a separate scan that names secrets

**Decision:** `mitch scan --only kv-age` reads every KV v2 secret's metadata and stores each secret's path with its created and updated times. It runs on its own, with its own policy: `list` and `read` on `<mount>/metadata/*`, nothing on `data/` and nothing in `sys/`. Mount discovery uses `sys/internal/ui/mounts`, which needs no grant. `custom_metadata` and the user who wrote each version are dropped as they are read. Names stay out of logs. See [KV secret age](kv-age.md).
**Impact:** You can hand this scan a token that cannot read any secret value or any Vault configuration. A report without names could only say "a secret is 400 days old", not which one, so this report names them. KV metadata is not meant to hold secrets, so names are treated like the rest of the inventory: encrypted in the database, plain text only in output you ask for. The full scan still only counts secrets.

**Decision:** Age is measured from `updated_time`, which Vault changes only when a new version is written, and counted to when the scan started.
**Impact:** Editing metadata does not make a secret look fresh, and a report on an old scan never changes. The scan sends one request per secret, so large mounts take longer than the full scan's counting.

## One Go binary, no runtime

**Decision:** Mitch is written in Go and ships as one static binary per platform (macOS arm64/amd64, Linux arm64/amd64, Windows amd64), plus a small Docker image.
**Impact:** Nothing else to install or maintain: no Node, Python or package manager. All dependencies are pure Go and compiled in.

## SQLite storage, encrypted by Mitch

**Decision:** Scan results are stored in a local SQLite file. Each scan is encrypted as a whole by Mitch, with a key derived from your passphrase; only ids and timestamps stay in the clear. `mitch scan` saves by default and unlocks the database before contacting Vault. See [How Mitch protects your data](data-security.md).
**Impact:** A stolen database file or backup is unreadable without the passphrase. If you lose the passphrase, your scan history cannot be recovered. Run `mitch init` once before your first scan, or use `--no-save` for a one-off JSON inventory.

## Diffs compare saved scans only

**Decision:** `mitch diff` compares two saved scans. It never contacts Vault, and it lists a warning instead of guessing when a scan skipped checks or left a part out.
**Impact:** Save a scan before and after a change to see what changed. If a scan was partial, read the warnings before trusting a "removed" line.

## Reports in Markdown and JSON

**Decision:** `mitch report` and `mitch diff` show Markdown in the terminal. `--output` also saves a file, in JSON or Markdown depending on its extension. No CSV or HTML; the planned `mitch serve` web UI covers browsing.
**Impact:** One run gives you something to read and a JSON file for scripts. Markdown pastes cleanly into a pull request, ticket or wiki.

## Git as the source of truth

**Decision:** Mitch recommends that all Vault policies live in git as HCL files used by Terraform, and that all Vault configuration is Terraform. You point Mitch at a local checkout; Mitch never clones or holds git credentials.
**Impact:** Without a repository, every report contains one high-severity finding saying Vault config can't be confirmed as managed as code. `--fail-on` never counts it, because CI often cannot reach the repository where Terraform is kept. With a repository, Mitch reports drift between git and the live Vault.
**Decision:** Mitch reads the Terraform with HCL v2, the library Terraform uses, and works out only what it can without running Terraform. Variables, module inputs, `count` and `for_each` are listed as "not checked", never as drift. Drift is computed each time a report is built, never stored. See [Comparing with git](git-drift.md).
**Impact:** `mitch report --repo` needs no Terraform binary, state, cloud credentials or Vault token. A resource built from variables is not compared, and its kind is not reported as "not in git" where it could be the missing object, so check the "Not checked" list.

## Policy findings parsed the way Vault parses them

**Decision:** Mitch parses ACL policies with HCL v1, the library and version Vault itself uses, and applies Vault's path priority rules. HCL v2 is used only for reading Terraform with `--repo`. Findings are computed from the saved scan each time, never stored. See [Policy findings](findings.md).
**Impact:** A finding describes what Vault actually enforces, including old `policy = "write"` shorthand and JSON policies. Upgrading Mitch improves findings on scans you already saved.

**Decision:** Findings have four severities: critical, high, medium, low. They only change the exit code when you ask, with `mitch report --fail-on SEVERITY` (exit code 4).
**Impact:** Adding findings did not break existing scripts. In CI, pick the lowest severity you want to block on.

## Sudo is opt-in

**Decision:** Some Vault endpoints require the `sudo` capability. Mitch skips them unless you pass `--sudo` and attach the published sudo add-on policy.
**Impact:** The default scan needs no `sudo`. Audit devices and plugin checksums are only checked with `--sudo`, and the report lists what was skipped.

## CLI and local UI, no scheduler

**Decision:** One binary provides the CLI and a local read-only web UI (`mitch serve`). Mitch has no built-in scheduler.
**Impact:** Run it once, in CI, or on a schedule with cron or the tool you already use.

**Decision:** `mitch serve` unlocks the database in the terminal, the same way as every other command, and prints a link with a random access token that is new each run. Pages need the token.
**Impact:** The passphrase never goes through the browser. Other users and web pages on the same machine can reach `127.0.0.1` but cannot read your scans. Reopen the printed link after each restart. See [The web UI](web-ui.md).

## No AI in v1

**Decision:** Every count, finding and Terraform file comes from deterministic code. A later version may let you connect your own AI provider for explanations, off by default.
**Impact:** Results are repeatable and nothing about your Vault is sent to a third party.

## Supported Vault versions

**Decision:** Vault 1.19 and later, tested against 2.x.
**Impact:** Older versions may work but are not tested. CI tests against Vault Community, so Enterprise namespaces are covered by unit tests only. In particular, the Terraform provider aliases for namespaces have not been run against Vault Enterprise yet.
