---
title: How Mitch protects your data
weight: 11
---

Mitch saves each scan in a local SQLite file, encrypted with a key that only your passphrase can unlock. A stolen database file or a leaked backup is unreadable without the passphrase. To set it up, see [Saving scans](saving-scans.md).

## What Mitch stores

- Mount, auth method, plugin, namespace and configuration details from Vault.
- ACL policy text.
- The number of secrets and folders in each KV mount. A full scan does not store key or folder names.
- For a KV age scan (`mitch scan --only kv-age`) only: each KV v2 secret's path, created and updated times, current version, and whether that version is deleted or destroyed. See [KV secret age](kv-age.md).
- The Vault address that was scanned.

All of this is encrypted. Only each scan's id and its start, finish and save times are stored in the clear, so `mitch history` can list scans.

## What Mitch never stores

- Secret values. Mitch never reads them.
- KV key and folder names from a full scan. Mitch counts them and drops the names.
- KV `custom_metadata`, and the Vault user who wrote each secret version. The KV age scan drops them as it reads them.
- Vault tokens or your passphrase.

## Why path names are sensitive

Vault's own docs warn that key names are not filtered by policy and can contain sensitive information ([KV v2 list](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#list-secrets)). An inventory of path names is also a map for an attacker. The full scan never records them. The KV age scan records them, because a list of old secrets is useless without their names; they are encrypted with the rest of the scan. Both redact them in logs (see [Logging](logging.md)).

## Encryption at rest

Disk encryption alone is not enough: it doesn't protect data once the machine is unlocked, or a database copied into a backup. Mitch encrypts the data itself, using envelope encryption:

```mermaid
flowchart LR
    pass["Your passphrase"] -- "Argon2id + salt" --> kek["Key-encryption key<br>(never stored)"]
    kek -- "unwraps" --> wrapped[("Wrapped data key<br>in mitch.db")]
    wrapped --> dk["Data key<br>(in memory only)"]
    dk -- "AES-256-GCM,<br>bound to scan id" --> scans[("Encrypted scans<br>in mitch.db")]
```

1. `mitch init` creates a random 256-bit **data key**. Each scan is encrypted with it using AES-256-GCM from Go's standard library ([crypto/cipher](https://pkg.go.dev/crypto/cipher#NewGCM)), with a fresh random nonce each time.
2. Each encrypted scan is bound to its scan id. A blob copied onto another row fails to decrypt instead of showing the wrong scan.
3. The data key is stored only in wrapped (encrypted) form. It is wrapped with a key derived from your **passphrase** using Argon2id ([x/crypto/argon2](https://pkg.go.dev/golang.org/x/crypto/argon2)): time 3, 64 MiB of memory, 4 threads, and a random salt per database. These are RFC 9106's settings for machines that can't spare 2 GiB. They are stored in the file, so later versions can raise them.
4. Passphrases must be at least 12 characters. A wrong passphrase is rejected before anything is read.
5. The passphrase comes from a prompt that does not show what you type, `MITCH_PASSPHRASE`, or `--passphrase-file`. Mitch never writes it to disk or to logs.

The database file is created readable only by its owner (`0600`). Mitch warns you if the database can be read by other users, with the `chmod` command to fix it. It refuses a `--passphrase-file` that other users can read, because that file unlocks everything; `--allow-insecure-passphrase-file` overrides this for CI and non-interactive runs (see [Saving scans](saving-scans.md#passphrase-files)).

## Changing the passphrase

`mitch passphrase` wraps the same data key again with your new passphrase and a new salt. The saved scans are not re-encrypted, so the change is instant. See [Saving scans](saving-scans.md#5-change-the-passphrase).

What a change does not do:

- **Old copies still open with the old passphrase.** A backup made before the change holds the old wrapped key.
- **The data key stays the same.** Someone who had both the old passphrase and an old copy of the file can recover the data key, and with it read newer copies too.

If the old passphrase may have leaked together with a copy of the database, changing the passphrase is not enough: create a new database with `mitch init` and scan again.

**A lost passphrase cannot be recovered.** No one, including the Mitch maintainers, can decrypt the scans without it.

## The web UI

`mitch serve` keeps the database unlocked while it runs, and shows decrypted scans to any browser that has its access token. The token is random (256 bits), new each run, printed only to the terminal, and compared in constant time. Pages are sent with `Cache-Control: no-store` and a Content Security Policy that allows no scripts. The UI uses plain HTTP, so it listens on `127.0.0.1` by default and Mitch warns when it listens anywhere else. See [The web UI](web-ui.md).

## Plain-text output

Some commands print scan data in plain text, because other tools need to read it. Mitch logs a warning each time:

- `mitch scan --no-save` and `mitch scan --output FILE`
- `mitch export`
- `mitch report` and `mitch diff`
- `mitch terraform` (the files it writes)

Files are created readable only by you (`0600`). Treat the output as sensitive: it describes your Vault's layout and contains every ACL policy.
