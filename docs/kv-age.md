---
title: KV secret age
weight: 8
---

`mitch scan --only kv-age` reports when each secret in your KV version 2 mounts was created and last updated, and how many days old that makes it. `mitch report --kv-min-age-days N` then lists the secrets at least N days old, so you can find ones nobody has rotated.

It runs on its own, with its own small Vault policy. The token needs `list` and `read` on `<mount>/metadata/*` and nothing else: no access to secret values and no `sys/` grants.

KV version 1 keeps no metadata, so it has no created or updated times. This scan reads KV v2 mounts only.

## 1. Create the policy and token

Print the policy for your KV v2 mounts. Repeat `--kv2-mount` for each one:

```shell
mitch policy --kv-age --kv2-mount secret/ --kv2-mount team-kv/ > mitch-scanner-kv-age.hcl
vault policy write mitch-scanner-kv-age mitch-scanner-kv-age.hcl
vault token create -policy=mitch-scanner-kv-age -ttl=1h
```

The policy looks like this for each mount:

```hcl
path "secret/metadata/*" {
  capabilities = ["list", "read"]
}
```

- `list` returns secret names ([KV v2 list secrets](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#list-secrets)).
- `read` returns each secret's metadata: created and updated times, version numbers and version history ([KV v2 read secret metadata](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-metadata)). It never returns the secret value, which lives under `<mount>/data/`.
- Reading metadata also returns any `custom_metadata` set on a secret, and on newer Vault versions the name of the user who wrote each version. Mitch drops these fields as it reads them, so they never reach the database, logs or reports.

On Vault Enterprise, write the policy in the namespace that holds the mounts.

## 2. Run the scan

```shell
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=<token from step 1>

mitch scan --only kv-age
```

Without `--kv2-mount`, Mitch reads every KV v2 mount the token can see. It finds them with `GET sys/internal/ui/mounts`, which Vault answers for any token and lists the mounts the token has a capability inside ([sys/internal/ui/mounts](https://developer.hashicorp.com/vault/api-docs/system/internal-ui-mounts)). The `vault kv` commands use the same endpoint. Vault marks it as internal, with no promise that it stays the same between versions. If it ever stops working, Mitch fails with an error that tells you to name the mounts instead:

```shell
mitch scan --only kv-age --kv2-mount secret/ --kv2-mount team-kv/
```

Mitch checks each named mount with `GET sys/internal/ui/mounts/<mount>`, which also needs no extra grant. A path that is not a mount, is not KV version 2, or that the token has no access to is skipped with the reason, and the scan exits with code 5.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--only kv-age` | | Run only the KV age scan. Every other check is listed as left out on purpose. |
| `--kv2-mount MOUNT` | every KV v2 mount the token can see | Read only this mount. Repeat for more. |
| `--namespace NAMESPACE` | root | On Vault Enterprise, the namespace to read. One namespace per scan, because finding namespaces needs a `sys/` grant this policy does not have. Not tested against a real Vault Enterprise cluster yet. |

`--sudo` and `--kv` cannot be combined with `--only kv-age`. The other `mitch scan` flags (`--no-save`, `--output`, `--timeout`, `--db`, `--passphrase-file`) work as described in [Scanning Vault](scanning.md).

The scan sends one `LIST` per folder and one `GET` per secret, one request at a time, so the load on Vault stays low. Large mounts take a while: raise `--timeout` (default `10m`) if a scan stops early.

## 3. Report on it

```shell
mitch report
```

A report on a KV age scan shows the scan gaps and the KV secret age section:

- One row per mount with how many secrets fall into each age band: under 30 days, 30 to 89, 90 to 364, and 365 or more. "Read" shows how many secrets' metadata Mitch could read out of how many it listed.
- Every secret, oldest first, with its path, age in days, last updated date, created date, current version and state.

To list only the old ones:

```shell
mitch report --kv-min-age-days 365
```

The age bands still count every secret; only the list is filtered. `--kv-min-age-days 0` (the default) lists everything.

A KV age report has no policy or git findings, because the scan reads no policies or mounts. `--fail-on` never fails on it.

`mitch serve` shows the same report in the browser. See [The web UI](web-ui.md).

## How age is measured

**Age is the number of whole days between the secret's last update and when the scan started.** It is counted from the scan, not from today, so a report on an old scan always shows the same numbers.

"Last update" is the secret's `updated_time`. Vault sets it only when a new version of the secret is written ([KV plugin source](https://github.com/hashicorp/vault-plugin-secrets-kv/blob/main/path_data.go)). Editing the secret's metadata (such as `custom_metadata` or `max_versions`) and deleting, undeleting or destroying a version do not change it. Mitch's integration tests check the metadata-edit case against Vault 1.19 and 2.x.

| State | Meaning |
| --- | --- |
| `active` | The newest version can be read. |
| `deleted` | The newest version is soft-deleted and can still be undeleted. A version with a future `deletion_time` (from `delete_version_after`) is still `active`. |
| `destroyed` | The newest version was destroyed for good. |
| `no versions` | Metadata exists for this path, but no version was ever written. |

Listing returns every key that has metadata, so deleted and destroyed secrets are included. They are often the ones worth cleaning up.

## Comparing two KV age scans

`mitch diff` compares two KV age scans and shows secrets added, removed, and updated (with the old and new `updated_time` and `current_version`). A KV age scan cannot be compared with a full scan: every mount and policy would look removed. See [Comparing scans](comparing-scans.md).

## What is stored

A KV age scan stores each secret's path inside the mount, its created and updated times, its current version number, and whether that version is deleted or destroyed. It is encrypted like every scan. Secret names are never written to logs: a request is logged as `secret/metadata/<redacted>`. See [How Mitch protects your data](data-security.md).

## Output

In the scan's JSON, each namespace has a `kv_ages` list, `null` for every other kind of scan. Each entry looks like this:

```json
{
  "mount": "secret/",
  "secrets_listed": 2,
  "secrets": [
    {
      "path": "app/db",
      "created_time": "2025-03-01T09:12:44.12Z",
      "updated_time": "2025-11-20T16:03:10.5Z",
      "current_version": 4,
      "current_version_deleted": false,
      "current_version_destroyed": false
    }
  ],
  "complete": false
}
```

`complete` is `false` when a folder could not be listed or a secret's metadata could not be read. The reason, with the HTTP status and the policy command to run, is under `skipped`. The walk also fills `kv_counts` for the same mounts.

In `mitch report --format json`, the section is `kv_age`, with `mounts` (the age bands) and `secrets` (filtered by `--kv-min-age-days`).
