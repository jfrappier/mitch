<p align="center">
  <img src="docs/assets/logo.png" alt="Mitch the bulldog" width="200">
</p>

<h1 align="center">Mitch</h1>

<p align="center">
  <strong>A read-only inventory and audit tool for HashiCorp Vault.</strong><br>
  <a href="https://github.com/jfrappier/mitch/actions/workflows/ci.yml"><img src="https://github.com/jfrappier/mitch/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="https://jfrappier.github.io/mitch/">Documentation</a> ·
  <a href="docs/data-security.md">How your data is protected</a> ·
  <a href="docs/design-decisions.md">Design decisions</a>
</p>

---

People often ask how to run reports in Vault, but Vault is not a CMDB or an inventory tool. Mitch scans a Vault cluster and saves what it finds, encrypted, so you can answer questions like "how many secrets do we have?", "which plugins were installed by hand?" and "what changed since last week?"

> [!NOTE]
> **Early development.** Everything below works today. Install a [release binary or the Docker image](docs/installing.md).

## What Mitch does

| | |
| --- | --- |
| **Scan** | Secrets engines, auth methods, plugins (built in or registered by hand), server configuration, audit devices, namespaces (Enterprise), ACL policies, and KV secret counts. A separate [KV age scan](docs/kv-age.md) reports when each KV v2 secret was last updated, with a token that can only read metadata. |
| **Report** | A summary of one scan, in the terminal as Markdown, or saved as Markdown or JSON. |
| **Findings** | Risky ACL policies, such as root-equivalent grants, write access to policies or mounts, and denies that do not block what they seem to. `--fail-on` fails a CI job on them. |
| **Git drift** | `--repo` compares a scan with the Terraform in your git checkout: policies and mounts in Vault but not in git, in git but not in Vault, or different. |
| **Diff** | What changed between two saved scans. |
| **Terraform** | Writes Terraform, with import blocks, so Terraform can adopt your existing Vault setup. |
| **Web UI** | Browse scans, reports and changes in a local, read-only web page. |

## How it works

```mermaid
flowchart LR
    vault[("Vault")]
    scan["mitch scan"]
    db[("mitch.db<br>encrypted scans")]
    report["mitch report"]
    diff["mitch diff"]
    tf["mitch terraform"]
    serve["mitch serve"]
    export["mitch export"]

    vault -- "read-only API calls" --> scan
    scan -- "AES-256-GCM" --> db
    db --> report
    db --> diff
    db --> tf
    db --> serve
    db --> export
```

Only `mitch scan` talks to Vault. Every other command reads the saved scans, so you can report, compare and generate Terraform without a Vault token.

## Quick start

You need a Vault token with Mitch's policy; [Scanning Vault](docs/scanning.md) shows how to create it.

```shell
# Install first: see docs/installing.md (release binaries and ghcr.io/jfrappier/mitch)

mitch init                          # create the encrypted database; asks for a passphrase
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=...              # a token with Mitch's policy
mitch scan                          # scan Vault and save the result
mitch report                        # summarize the newest scan
mitch serve                         # browse it in your browser
```

## Design principles

- **Read-only.** Mitch never writes to Vault and never reads secret values. The full scan counts KV secrets without naming them; the opt-in KV age scan names them so you can find old ones.
- **One binary, nothing to install.** A single Go binary for macOS, Linux and Windows, plus a small Docker image.
- **Encrypted at rest.** Scans are encrypted with a key that only your passphrase unlocks. See [How Mitch protects your data](docs/data-security.md).
- **Least privilege.** Mitch prints the exact Vault policy it needs. Endpoints that need `sudo` are skipped unless you opt in with `--sudo`.
- **Fails loudly.** Every skipped check is logged with the reason and the next step, and changes the exit code.

## Documentation

Start at the [documentation index](docs/README.md).

## Supported Vault versions

Vault 1.19 and later, including 2.x. CI tests against 1.19.5 and 2.2.2.

## License

Apache License 2.0. See [LICENSE](LICENSE).
