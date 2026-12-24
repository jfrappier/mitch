---
title: Reports
weight: 4
---

`mitch report` summarizes one saved scan: what is in Vault, counted and grouped, and anything the scan could not read. It reads only the saved, encrypted scan and never contacts Vault.

It needs the same database and passphrase as the other commands. See [Saving scans](saving-scans.md).

## 1. Show a report

```shell
mitch report
```

This shows the newest saved scan as Markdown in the terminal. To pick another scan, pass its id from `mitch history`:

```shell
mitch report --scan 4895f3d21c84b3d1
```

## 2. Save it

```shell
mitch report --output report.json
```

The terminal still shows the Markdown, and `report.json` gets the same report as JSON. Use `--output report.md` to save the Markdown instead.

## 3. Compare it with git

```shell
mitch report --repo ~/src/vault-terraform
```

This also compares the scan with the Terraform in a local git checkout. Without `--repo`, the report has one high finding, MITCH-GIT-001. See [Comparing with git](git-drift.md).

## What the report shows

| Section | What it lists |
| --- | --- |
| Header | Scan id and time, Vault address, version, edition, cluster name, and whether sudo checks ran. |
| Summary | Counts of namespaces, secrets engines, auth methods, ACL policies, KV secrets, plugins, deprecated items, skipped checks and findings by severity. |
| Scan gaps | Checks that could not run (with the HTTP status, reason and next step) and checks left out on purpose, such as sudo checks. Only shown when there are any. |
| Findings | Problems in ACL policies and differences from git, most serious first, with the rule, path, file, line and a suggested fix. Also any policy that could not be parsed. See [Policy findings](findings.md) and [Comparing with git](git-drift.md). |
| Git comparison | The `--repo` checkout, how many Terraform files and resources were read, and what could not be checked or compared. |
| Mounts by type | Secrets engines and auth methods counted by type, most common first. |
| Secrets engines, Auth methods | Every mount, by namespace, with its type, plugin version and description. |
| KV secrets | Secrets and folders per KV mount. "no, counts are a lower bound" means part of the mount could not be listed. |
| KV secret age | Only for a KV age scan, which shows just this section and the scan gaps. See [KV secret age](kv-age.md#3-report-on-it). |
| Registered plugins | Plugins added to the catalog by hand, not shipped with Vault. The SHA256 needs `--sudo`. Built-in plugins are counted by type. |
| Deprecated | Mounts, and plugins registered by hand, that Vault marks as deprecated, pending removal or removed ([Vault deprecation](https://developer.hashicorp.com/vault/docs/updates/deprecation)). Only shown when there are any. |
| ACL policies | Each policy's name and number of lines. The full text is in `mitch export`. |
| Audit devices | Each audit device. Needs `--sudo`. |
| Vault version history | Every version this cluster has run. |

If the scan skipped checks, Mitch also logs a warning that the report is incomplete. The counts leave out what could not be read, so "at least" is shown where a count may be low.

> **Not built yet:** unused policies.

## Output and files

`mitch report` and `mitch diff` handle output the same way:

| You run | The terminal shows | The file gets |
| --- | --- | --- |
| `mitch report` | Markdown | no file |
| `mitch report --output report.json` | Markdown | JSON |
| `mitch report --output report.md` | Markdown | Markdown |
| `mitch report --format json` | JSON, for piping into `jq` | no file |

The file's format comes from its extension: `.json` or `.md`, in any case. Any other extension is rejected before the passphrase is read. Files are created readable only by you (`0600`). In JSON, every list is `[]` when empty, except `kv_counts`, `kv_age` and `audit_devices`, which are `null` when the scan did not collect them.

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--scan ID` | newest scan | The scan to report on. |
| `--format markdown\|json` | `markdown` | What the terminal shows. |
| `--output FILE` | none | Also save to `FILE`: `.json` saves JSON, `.md` saves Markdown. |
| `--repo PATH` | none | Compare the scan with the Terraform in this local git checkout. See [Comparing with git](git-drift.md). |
| `--fail-on SEVERITY` | never | Exit with code 4 when any finding, policy or git, is at or above `critical`, `high`, `medium` or `low`. MITCH-GIT-001 (no `--repo`) is never counted. The report still prints. See [Policy findings](findings.md#2-fail-a-ci-job-on-findings). |
| `--kv-min-age-days N` | `0` | For a KV age scan, list only secrets at least `N` days old. See [KV secret age](kv-age.md#3-report-on-it). |
| `--db PATH`, `--passphrase-file FILE` | | See [Saving scans](saving-scans.md). |

## The output is plain text

The report describes your Vault's layout from the encrypted scan, so Mitch logs a warning each time it shows or saves one. See [How Mitch protects your data](data-security.md#plain-text-output).
