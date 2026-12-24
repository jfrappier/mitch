---
title: Developing Mitch
weight: 15
---

## Requirements

- Go, at the version in [`go.mod`](https://github.com/jfrappier/mitch/blob/main/go.mod). With Go 1.21 or later installed, `go` downloads the right version automatically ([Go toolchains](https://go.dev/doc/toolchain)).
- [golangci-lint](https://golangci-lint.run) v2.15.0 for linting.
- [Hugo](https://gohugo.io/installation/) v0.169.0, extended edition, only to preview the documentation site.

## Common tasks

| Task | Command |
| --- | --- |
| Run all unit tests | `go test -race -count=1 ./...` |
| Run integration tests | See [Integration tests](#integration-tests) |
| Lint | `golangci-lint run ./...` |
| Check formatting | `gofmt -l .` (prints nothing when everything is formatted) |
| Build for your machine | `go build -o mitch ./cmd/mitch` |
| Build a static binary for another platform | `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o mitch ./cmd/mitch` |
| Preview the documentation site | `cd website && hugo server`, then open the address it prints |

CI runs all of these on every pull request. See [`.github/workflows/ci.yml`](https://github.com/jfrappier/mitch/blob/main/.github/workflows/ci.yml) and [`.github/workflows/docs.yml`](https://github.com/jfrappier/mitch/blob/main/.github/workflows/docs.yml).

## Coding standards

- **Readable over clever.** Write for someone who doesn't know Go: descriptive names, one step per line, no chained one-liners.
- **Comment the why.** Every function says what it does. Every call to Vault names the endpoint.
- **Fail loud and specific.** Errors say what failed, where (Vault path or file), the HTTP status, and what to do next. Never swallow an error.
- **One log format.** Use the logger from `internal/logging` and its field constants. See [Logging](logging.md).
- **No new dependencies without approval.** Each one must be pure Go, open source, maintained, and have a named fallback.
- **Test everything.** New code comes with tests.

## Approved dependencies

| Package | Purpose | Fallback |
| --- | --- | --- |
| `github.com/hashicorp/vault/api` | Vault HTTP client | Standard library `net/http` |
| `github.com/hashicorp/hcl` (v1) | Parse ACL policies exactly as Vault does; Vault uses this library and version | None equivalent |
| `modernc.org/sqlite` | SQLite driver, no cgo | `github.com/ncruces/go-sqlite3` |
| `golang.org/x/crypto/argon2` | Passphrase key derivation | Standard library `crypto/pbkdf2` |
| `golang.org/x/term` | Passphrase prompt that does not echo | `MITCH_PASSPHRASE` or `--passphrase-file` only |
| `github.com/hashicorp/hcl/v2` | Read Terraform files for `--repo`; Terraform uses this library | None equivalent |

Each is added in the pull request that first needs it. In use today: all six. `hcl/v2` brings `github.com/zclconf/go-cty`, its value type, which Mitch imports directly because `hcl/v2`'s functions take and return `cty` values. It also brings `agext/levenshtein`, `apparentlymart/go-textseg`, `mitchellh/go-wordwrap` and `golang.org/x/{mod,sync,tools}`, all pure Go.

`vault/api` brings in these indirect dependencies, all pure Go: `cenkalti/backoff`, `go-jose/go-jose`, HashiCorp's `errwrap`, `go-cleanhttp`, `go-multierror`, `go-retryablehttp`, `go-rootcerts`, `go-secure-stdlib`, `go-sockaddr`, `mitchellh/go-homedir`, `mitchellh/mapstructure`, `ryanuber/go-glob`, and `golang.org/x/{net,text,time}`. `modernc.org/sqlite` brings in `modernc.org/{libc,mathutil,memory}`, `dustin/go-humanize`, `google/uuid`, `mattn/go-isatty`, `ncruces/go-strftime`, `remyoudompheng/bigfft` and `golang.org/x/sys`, all pure Go. The exact versions are in [`go.mod`](https://github.com/jfrappier/mitch/blob/main/go.mod).

`modernc.org/sqlite` must stay on the `modernc.org/libc` version its own `go.mod` names ([driver docs](https://pkg.go.dev/modernc.org/sqlite)). This is enforced, so nobody has to remember it:

- [`.github/dependabot.yml`](https://github.com/jfrappier/mitch/blob/main/.github/dependabot.yml) tells Dependabot never to propose a `libc`-only update.
- The CI job `dependency-pins` fails if the two versions disagree, and prints the command to fix it.

To upgrade, run `go get modernc.org/sqlite@<version> && go mod tidy`. That moves `libc` along with it.

## Integration tests

Integration tests run Mitch against a real Vault dev server. They only build with the `integration` tag, and they fail (not skip) when the two variables below are missing, so a misconfigured run can't pass by accident.

Start a Vault dev server in Docker. The official image runs a dev server by default and takes its root token from `VAULT_DEV_ROOT_TOKEN_ID` ([hashicorp/vault on Docker Hub](https://hub.docker.com/r/hashicorp/vault)). The image is multi-arch, so this works on Apple Silicon:

```shell
docker run -d --name vault-dev -p 8200:8200 --cap-add=IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault:2.2.2
```

Run the tests:

```shell
MITCH_TEST_VAULT_ADDR=http://127.0.0.1:8200 MITCH_TEST_VAULT_ROOT_TOKEN=root go test -tags integration -count=1 -v ./...
```

To also check the generated Terraform with a real `terraform plan`, add the `terraform` tag and point `MITCH_TEST_TERRAFORM` at a Terraform 1.5+ binary ([install Terraform](https://developer.hashicorp.com/terraform/install)). `terraform init` downloads the `hashicorp/vault` provider, so this needs internet access:

```shell
MITCH_TEST_VAULT_ADDR=http://127.0.0.1:8200 MITCH_TEST_VAULT_ROOT_TOKEN=root MITCH_TEST_TERRAFORM="$(command -v terraform)" go test -tags "integration terraform" -count=1 -v -run TestTerraform ./internal/cli/
```

Remove the server when you are done:

```shell
docker rm -f vault-dev
```

CI runs the same tests, including the Terraform one, against Vault 1.19.5 and 2.2.2. Never point these variables at a real cluster: the tests create policies and tokens.

## Documentation site

The pages in `docs/` are the documentation. The `website/` folder turns them into the site at https://jfrappier.github.io/mitch/ with [Hugo](https://gohugo.io/documentation/) and the [Hextra](https://imfing.github.io/hextra/) theme. Hextra is a Hugo module pinned in `website/go.mod`; it is not part of the Mitch binary.

- **Write docs in `docs/` only.** Each page starts with front matter: `title` (shown as the page heading and in the sidebar) and `weight` (its place in the sidebar, lowest first). Do not add a `#` heading; the title is the heading.
- **Link pages by file name**, for example `[Reports](reports.md)`. Links work both on GitHub and on the site. Link anything outside `docs/` with its full GitHub URL.
- **No custom CSS or JavaScript.** The site uses Hextra as it ships, so theme upgrades stay simple.
- **CI builds the site on every pull request** and fails on any Hugo warning. A push to `main` publishes it to GitHub Pages.

## Releasing

A release is a version tag. You can push the tag yourself, or have the workflow create it (see [Release without pushing a tag](#release-without-pushing-a-tag)). Either way, [`.github/workflows/release.yml`](https://github.com/jfrappier/mitch/blob/main/.github/workflows/release.yml) runs, and:

1. Builds the binaries for every platform in the [Installing](installing.md) table, and writes `SHA256SUMS`.
2. Runs the arm64 binaries on real arm64 machines (a Mac and a Linux runner).
3. Builds the linux/amd64 and linux/arm64 image, pushes it to `ghcr.io/jfrappier/mitch`, and signs a build provenance attestation for it.
4. Pulls the pushed image on amd64 and arm64 runners and runs it.
5. Signs build provenance attestations for the binaries, then creates the GitHub Release with the binaries and `SHA256SUMS` attached and notes generated from the merged pull requests.

The release is created last, so a failure in any earlier step means no release. Every pull request runs steps 1 to 4 without pushing anything.

Only plain versions publish: the tag must look like `v0.1.0` ([tag filter docs](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#filter-pattern-cheat-sheet)). A tag such as `v0.1.0-rc1` does nothing.

To release, from an up-to-date `main` whose CI is green:

```shell
git tag v0.1.0
git push origin v0.1.0
```

Then watch the run on the [Actions tab](https://github.com/jfrappier/mitch/actions/workflows/release.yml).

### Release without pushing a tag

1. Open the [release workflow](https://github.com/jfrappier/mitch/actions/workflows/release.yml) and click **Run workflow**.
2. Leave the branch on `main`, enter the version (such as `v0.1.0`) and click **Run workflow**.

The run checks that it is on `main`, that the version looks like `v0.1.0`, and that the tag does not exist yet, and stops with an error if any of these fails. It builds and checks everything exactly as a tag push does, then creates the tag on the `main` commit it built, at the same moment it creates the release ([`gh release create --target`](https://cli.github.com/manual/gh_release_create)). If any step fails, no tag and no release are created. The image may already be on GHCR by then; running the workflow again with the same version replaces it.

#### When GitHub has no macOS arm64 machine

The release runs `mitch-darwin-arm64` on a GitHub macOS arm64 machine before publishing. When GitHub has no capacity, that job is cancelled with "The job was not acquired by Runner of type hosted even after multiple attempts", and no release is created. To release anyway, run the workflow by hand as above and tick **skip_macos_run_check**. The darwin arm64 binary is still built, checksummed and attested; it is just not run on a Mac first, and the release notes say so. Tag pushes and pull requests always run the macOS check.

### After the first release only: make the image public

GitHub makes a new package private ([docs](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility#configuring-visibility-of-packages-for-your-personal-account)), so nobody else can pull it until you change this once:

1. Open the [mitch package page](https://github.com/users/jfrappier/packages/container/package/mitch) and click **Package settings** on the right.
2. At the bottom, under **Danger Zone**, click **Change visibility**, select **Public**, type `mitch` and confirm.

A public package cannot be made private again.
