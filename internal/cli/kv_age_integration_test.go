//go:build integration

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfrappier/mitch/internal/checks"
	"github.com/jfrappier/mitch/internal/exitcode"
	"github.com/jfrappier/mitch/internal/scan"
)

// createKVAgeToken loads the KV age policy for the test KV v2 mount and
// returns a token that has only that policy.
func (v integrationVault) createKVAgeToken(t *testing.T) string {
	t.Helper()
	policy := checks.RenderKVAgePolicy([]checks.KVMount{{Path: testKV2Mount, Version: 2}})
	err := v.root.Sys().PutPolicy(checks.KVAgePolicyName, policy)
	if err != nil {
		t.Fatalf("writing the %s policy failed: %v", checks.KVAgePolicyName, err)
	}
	return v.createToken(t, checks.KVAgePolicyName)
}

// kvAgeSecrets returns the secrets read in the test KV v2 mount, by path.
func kvAgeSecrets(t *testing.T, inventory *scan.Inventory) map[string]scan.KVSecretAge {
	t.Helper()
	for _, age := range inventory.Namespaces[0].KVAges {
		if age.Mount == testKV2Mount {
			byPath := map[string]scan.KVSecretAge{}
			for _, secret := range age.Secrets {
				byPath[secret.Path] = secret
			}
			return byPath
		}
	}
	t.Fatalf("no kv_ages entry for %s; got %+v", testKV2Mount, inventory.Namespaces[0].KVAges)
	return nil
}

func TestKVAgeScanWithOnlyTheKVAgePolicy(t *testing.T) {
	vault := setUpVault(t)
	vault.setUpKVMounts(t)

	// Custom metadata must never reach the inventory.
	_, err := vault.root.Logical().Write(testKV2Mount+"metadata/app/db", map[string]any{"custom_metadata": map[string]any{"owner": "custom-value-must-not-leak"}})
	if err != nil {
		t.Fatalf("writing custom metadata failed: %v", err)
	}

	token := vault.createKVAgeToken(t)
	exitCode, inventory, logs := vault.runScanAs(t, token, "--only", "kv-age")
	if exitCode != exitcode.Success {
		t.Fatalf("expected exit code %d, got %d\nlogs:\n%s", exitcode.Success, exitCode, logs)
	}

	// Discovery finds only the mount the token has access to.
	ages := inventory.Namespaces[0].KVAges
	if len(ages) != 1 || ages[0].Mount != testKV2Mount || !ages[0].Complete {
		t.Fatalf("expected exactly %s, complete, got %+v", testKV2Mount, ages)
	}

	secrets := kvAgeSecrets(t, inventory)
	for _, path := range []string{"top", "app/db", "app/api", hiddenFolder + "/x"} {
		secret, found := secrets[path]
		if !found {
			t.Errorf("expected %s in the KV age list, got %+v", path, secrets)
			continue
		}
		if secret.CreatedTime.IsZero() || secret.UpdatedTime.IsZero() || secret.CurrentVersion != 1 {
			t.Errorf("%s: expected times and version 1, got %+v", path, secret)
		}
		if time.Since(secret.UpdatedTime) > time.Hour {
			t.Errorf("%s: updated_time %s should be from this test run", path, secret.UpdatedTime)
		}
	}
	if !secrets["top"].CurrentVersionDeleted {
		t.Errorf("top was soft-deleted, got %+v", secrets["top"])
	}

	encoded, _ := json.Marshal(inventory)
	if strings.Contains(string(encoded), "must-not-leak") {
		t.Errorf("custom metadata reached the inventory:\n%s", encoded)
	}

	// Secret names are in the inventory (that is the point), never in logs.
	for _, name := range []string{hiddenFolder, "app/db", "app/api"} {
		if strings.Contains(logs, name) {
			t.Errorf("secret name %q leaked into the logs:\n%s", name, logs)
		}
	}
}

func TestKVAgeMetadataEditDoesNotChangeUpdatedTime(t *testing.T) {
	vault := setUpVault(t)
	vault.setUpKVMounts(t)
	token := vault.createKVAgeToken(t)

	_, before, logs := vault.runScanAs(t, token, "--only", "kv-age")
	if before == nil {
		t.Fatalf("the first scan wrote no inventory\nlogs:\n%s", logs)
	}

	// Editing metadata (not data) must leave updated_time alone; writing a
	// new version must move it.
	_, err := vault.root.Logical().Write(testKV2Mount+"metadata/app/db", map[string]any{"max_versions": 5, "custom_metadata": map[string]any{"a": "b"}})
	if err != nil {
		t.Fatalf("editing metadata failed: %v", err)
	}
	_, err = vault.root.Logical().Write(testKV2Mount+"data/app/api", map[string]any{"data": map[string]any{"value": "y"}})
	if err != nil {
		t.Fatalf("writing a new version failed: %v", err)
	}

	_, after, logs := vault.runScanAs(t, token, "--only", "kv-age")
	if after == nil {
		t.Fatalf("the second scan wrote no inventory\nlogs:\n%s", logs)
	}

	beforeSecrets := kvAgeSecrets(t, before)
	afterSecrets := kvAgeSecrets(t, after)
	if !afterSecrets["app/db"].UpdatedTime.Equal(beforeSecrets["app/db"].UpdatedTime) {
		t.Errorf("a metadata edit changed updated_time: %s -> %s", beforeSecrets["app/db"].UpdatedTime, afterSecrets["app/db"].UpdatedTime)
	}
	if !afterSecrets["app/api"].UpdatedTime.After(beforeSecrets["app/api"].UpdatedTime) || afterSecrets["app/api"].CurrentVersion != 2 {
		t.Errorf("a new version should move updated_time and bump the version, got %+v -> %+v", beforeSecrets["app/api"], afterSecrets["app/api"])
	}
}

func TestKVAgeNamedMountsTheTokenCannotUseAreSkipped(t *testing.T) {
	vault := setUpVault(t)
	vault.setUpKVMounts(t)
	token := vault.createKVAgeToken(t)

	exitCode, inventory, logs := vault.runScanAs(t, token, "--only", "kv-age", "--kv2-mount", testKV2Mount, "--kv2-mount", testKV1Mount)
	if exitCode != exitcode.PartialScan {
		t.Fatalf("expected exit code %d, got %d\nlogs:\n%s", exitcode.PartialScan, exitCode, logs)
	}
	if len(inventory.Namespaces[0].KVAges) != 1 {
		t.Errorf("expected only %s to be read, got %+v", testKV2Mount, inventory.Namespaces[0].KVAges)
	}
	if len(inventory.Skipped) != 1 || inventory.Skipped[0].Path != testKV1Mount || inventory.Skipped[0].HTTPStatus != 403 {
		t.Errorf("expected one 403 skip for %s, got %+v", testKV1Mount, inventory.Skipped)
	}
}

func TestKVAgeReportListsSecretsByAge(t *testing.T) {
	vault := setUpVault(t)
	vault.setUpKVMounts(t)
	token := vault.createKVAgeToken(t)
	testDatabase(t)

	exitCode, _, stderr := runForTest("init")
	if exitCode != exitcode.Success {
		t.Fatalf("init failed: %s", stderr)
	}
	t.Setenv("VAULT_ADDR", vault.address)
	t.Setenv("VAULT_TOKEN", token)
	t.Setenv("VAULT_NAMESPACE", "")

	exitCode, _, stderr = runForTest("scan", "--only", "kv-age")
	if exitCode != exitcode.Success {
		t.Fatalf("scan failed with exit code %d:\n%s", exitCode, stderr)
	}

	exitCode, stdout, stderr := runForTest("report")
	if exitCode != exitcode.Success {
		t.Fatalf("report failed with exit code %d:\n%s", exitCode, stderr)
	}
	for _, expected := range []string{"Scan type: KV age only", "## KV secret age", "| (root) | " + testKV2Mount + " | app/db | 0 |"} {
		if !strings.Contains(stdout, expected) {
			t.Errorf("report is missing %q:\n%s", expected, stdout)
		}
	}

	// Everything was just written, so nothing is a day old.
	exitCode, stdout, stderr = runForTest("report", "--kv-min-age-days", "1")
	if exitCode != exitcode.Success {
		t.Fatalf("report failed with exit code %d:\n%s", exitCode, stderr)
	}
	if !strings.Contains(stdout, "### Secrets 1 days old or more\n\nNone.") {
		t.Errorf("expected an empty list with --kv-min-age-days 1:\n%s", stdout)
	}
}
