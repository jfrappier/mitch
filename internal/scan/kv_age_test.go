package scan

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfrappier/mitch/internal/checks"
)

// metadataBody builds a GET <mount>/metadata/<path> answer. It includes the
// fields Mitch must drop (custom_metadata, created_by, last_updated_by), so
// tests can check they never reach the inventory.
func metadataBody(created string, updated string, currentVersion int, deletionTime string, destroyed bool) string {
	return `{"data":{
		"created_time":"` + created + `",
		"updated_time":"` + updated + `",
		"current_version":` + itoa(currentVersion) + `,
		"oldest_version":0,"max_versions":0,"cas_required":false,"delete_version_after":"0s",
		"custom_metadata":{"owner":"custom-value-must-not-leak"},
		"last_updated_by":{"actor":"actor-must-not-leak"},
		"versions":{"` + itoa(currentVersion) + `":{
			"created_time":"` + updated + `",
			"deletion_time":"` + deletionTime + `",
			"destroyed":` + boolText(destroyed) + `,
			"created_by":{"actor":"actor-must-not-leak","entity_id":"entity-must-not-leak"}}}}}`
}

func itoa(number int) string {
	encoded, _ := json.Marshal(number)
	return string(encoded)
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

// newFakeVaultWithKVAges returns a fake Vault where a token with only the
// KV age policy sees one KV v2 mount:
//
//	secret/   top (deleted), app/db, app/never (no versions), team/x/deep (destroyed)
//
// Everything outside secret/metadata/ and sys/internal/ui/mounts answers 403,
// like Vault would for that token.
func newFakeVaultWithKVAges() *fakeVault {
	fake := newFakeVault()
	for _, path := range []string{"sys/mounts", "sys/auth", "sys/policies/acl", "sys/plugins/catalog", "sys/config/state/sanitized"} {
		fake.set("GET", "", path, 403, `{"errors":["permission denied"]}`)
	}
	fake.set("PUT", "", "sys/capabilities-self", 403, `{"errors":["permission denied"]}`)

	fake.set("GET", "", "sys/internal/ui/mounts", 200, `{"data":{"auth":{},"secret":{
		"secret/":{"type":"kv","options":{"version":"2"}},
		"cubbyhole/":{"type":"cubbyhole","options":null},
		"kv1/":{"type":"kv","options":{"version":"1"}}}}}`)
	fake.set("GET", "", "sys/internal/ui/mounts/secret", 200, `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`)
	fake.set("GET", "", "sys/internal/ui/mounts/kv1", 200, `{"data":{"path":"kv1/","type":"kv","options":{"version":"1"}}}`)
	fake.set("GET", "", "sys/internal/ui/mounts/transit", 200, `{"data":{"path":"transit/","type":"transit","options":null}}`)
	fake.set("GET", "", "sys/internal/ui/mounts/secret/app", 200, `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`)
	fake.set("GET", "", "sys/internal/ui/mounts/other", 403, `{"errors":["preflight capability check returned 403"]}`)

	fake.set("LIST", "", "secret/metadata", 200, `{"data":{"keys":["top","app/","team/"]}}`)
	fake.set("LIST", "", "secret/metadata/app", 200, `{"data":{"keys":["db","never"]}}`)
	fake.set("LIST", "", "secret/metadata/team", 200, `{"data":{"keys":["x/"]}}`)
	fake.set("LIST", "", "secret/metadata/team/x", 200, `{"data":{"keys":["deep"]}}`)

	fake.set("GET", "", "secret/metadata/top", 200, metadataBody("2020-01-01T00:00:00Z", "2021-06-01T00:00:00.5Z", 2, "2022-01-01T00:00:00Z", false))
	fake.set("GET", "", "secret/metadata/app/db", 200, metadataBody("2023-01-01T00:00:00Z", "2024-03-01T12:00:00Z", 5, "", false))
	fake.set("GET", "", "secret/metadata/app/never", 200, `{"data":{"created_time":"2024-02-01T00:00:00Z","updated_time":"2024-02-01T00:00:00Z","current_version":0,"versions":{}}}`)
	fake.set("GET", "", "secret/metadata/team/x/deep", 200, metadataBody("2019-05-05T05:05:05Z", "2019-05-05T05:05:05Z", 1, "", true))

	return fake
}

func kvAgeOptions() Options {
	return Options{Only: OnlyKVAge, MitchVersion: "test"}
}

func TestKVAgeOnlyFindsMountsAndReadsMetadata(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	inventory, err := runFakeScan(t, fake, kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(inventory.Skipped) != 0 {
		t.Errorf("expected no skipped checks, got %+v", inventory.Skipped)
	}
	if inventory.Only != OnlyKVAge {
		t.Errorf("inventory must record --only kv-age, got %q", inventory.Only)
	}
	if len(inventory.Namespaces) != 1 {
		t.Fatalf("expected exactly one namespace, got %+v", inventory.Namespaces)
	}

	ages := inventory.Namespaces[0].KVAges
	if len(ages) != 1 || ages[0].Mount != "secret/" {
		t.Fatalf("expected only secret/ (cubbyhole and KV v1 are not KV v2), got %+v", ages)
	}
	age := ages[0]
	if !age.Complete || age.SecretsListed != 4 || len(age.Secrets) != 4 {
		t.Fatalf("expected 4 secrets, complete, got %+v", age)
	}

	expected := []KVSecretAge{
		{Path: "app/db", CreatedTime: mustTime(t, "2023-01-01T00:00:00Z"), UpdatedTime: mustTime(t, "2024-03-01T12:00:00Z"), CurrentVersion: 5},
		{Path: "app/never", CreatedTime: mustTime(t, "2024-02-01T00:00:00Z"), UpdatedTime: mustTime(t, "2024-02-01T00:00:00Z"), CurrentVersion: 0},
		{Path: "team/x/deep", CreatedTime: mustTime(t, "2019-05-05T05:05:05Z"), UpdatedTime: mustTime(t, "2019-05-05T05:05:05Z"), CurrentVersion: 1, CurrentVersionDestroyed: true},
		{Path: "top", CreatedTime: mustTime(t, "2020-01-01T00:00:00Z"), UpdatedTime: mustTime(t, "2021-06-01T00:00:00.5Z"), CurrentVersion: 2, CurrentVersionDeleted: true},
	}
	for index, want := range expected {
		got := age.Secrets[index]
		if got != want {
			t.Errorf("secret %d:\ngot  %+v\nwant %+v", index, got, want)
		}
	}

	// The walk counts keys too, so kv_counts is filled for the same mount.
	counts := inventory.Namespaces[0].KVCounts
	expectedCount := KVCount{Mount: "secret/", KVVersion: 2, Secrets: 4, Folders: 3, Complete: true}
	if len(counts) != 1 || counts[0] != expectedCount {
		t.Errorf("expected kv_counts %+v, got %+v", expectedCount, counts)
	}
}

func TestKVAgeOnlySendsOnlyMetadataRequests(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	_, err := runFakeScan(t, fake, kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	// The KV age policy grants nothing in sys/ except what Vault allows any
	// token (sys/health, sys/internal/ui/mounts). Nothing else may be called.
	allowedPrefixes := []string{"GET  sys/health", "GET  sys/internal/ui/mounts", "LIST  secret/metadata", "GET  secret/metadata/"}
	for _, request := range fake.requests {
		allowed := false
		for _, prefix := range allowedPrefixes {
			if strings.HasPrefix(request, prefix) {
				allowed = true
			}
		}
		if !allowed {
			t.Errorf("the KV age scan sent a request its policy does not cover: %q", request)
		}
		if strings.Contains(request, "secret/data") {
			t.Errorf("the KV age scan must never touch secret data, but sent %q", request)
		}
	}
}

func TestKVAgeOnlyDropsCustomMetadataAndActors(t *testing.T) {
	inventory, err := runFakeScan(t, newFakeVaultWithKVAges(), kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	encoded, _ := json.Marshal(inventory)
	if strings.Contains(string(encoded), "must-not-leak") {
		t.Errorf("custom_metadata or actor fields reached the inventory:\n%s", encoded)
	}
}

func TestKVAgeOnlyRedactsSecretNamesInLogs(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	// One failed read, so the failure path is logged too.
	fake.set("GET", "", "secret/metadata/app/db", 403, `{"errors":["permission denied"]}`)

	var logOutput bytes.Buffer
	_, err := runFakeScanWithLogs(t, fake, kvAgeOptions(), &logOutput)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	for _, name := range []string{"app", "never", "team", "deep", "top"} {
		if strings.Contains(logOutput.String(), "metadata/"+name) {
			t.Errorf("secret name %q leaked into the logs:\n%s", name, logOutput.String())
		}
	}
	if !strings.Contains(logOutput.String(), "secret/metadata/<redacted>") {
		t.Errorf("expected metadata reads to be logged as secret/metadata/<redacted>\nlogs:\n%s", logOutput.String())
	}
}

func TestKVAgeOnlyFailedReadMakesMountIncomplete(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("GET", "", "secret/metadata/app/db", 403, `{"errors":["permission denied"]}`)

	inventory, err := runFakeScan(t, fake, kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	age := inventory.Namespaces[0].KVAges[0]
	if age.Complete || age.SecretsListed != 4 || len(age.Secrets) != 3 {
		t.Errorf("expected 3 of 4 secrets read and incomplete, got %+v", age)
	}
	if len(inventory.Skipped) != 1 {
		t.Fatalf("expected one skipped entry, got %+v", inventory.Skipped)
	}
	skipped := inventory.Skipped[0]
	if skipped.Check != checks.CheckKVAge || skipped.HTTPStatus != 403 || !strings.Contains(skipped.Reason, "1 of 4 secrets") {
		t.Errorf("unexpected skipped entry %+v", skipped)
	}
	if !strings.Contains(skipped.NextStep, "mitch policy --kv-age --kv2-mount secret/") {
		t.Errorf("next step should name the exact policy command, got %q", skipped.NextStep)
	}
}

func TestKVAgeOnlyFailedFolderMakesMountIncomplete(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("LIST", "", "secret/metadata/team", 403, `{"errors":["permission denied"]}`)

	inventory, err := runFakeScan(t, fake, kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	age := inventory.Namespaces[0].KVAges[0]
	if age.Complete || len(age.Secrets) != 3 {
		t.Errorf("expected 3 secrets and incomplete, got %+v", age)
	}
	if len(inventory.Skipped) != 1 || inventory.Skipped[0].Check != checks.CheckKVAge {
		t.Fatalf("expected one kv_secret_age skipped entry, got %+v", inventory.Skipped)
	}
	if !strings.Contains(inventory.Skipped[0].NextStep, "mitch policy --kv-age") {
		t.Errorf("next step should name the KV age policy, got %q", inventory.Skipped[0].NextStep)
	}
}

func TestKVAgeOnlyServerErrorStopsScan(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("GET", "", "secret/metadata/app/db", 500, `{"errors":["internal error"]}`)

	_, err := runFakeScan(t, fake, kvAgeOptions())
	if err == nil {
		t.Fatal("expected HTTP 500 to stop the scan")
	}
	if !strings.Contains(err.Error(), "secret/") || strings.Contains(err.Error(), "app/db") {
		t.Errorf("the error must name the mount but not the secret, got %q", err.Error())
	}
}

func TestKVAgeOnlyNamedMountsAreChecked(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	options := kvAgeOptions()
	options.KVAgeMounts = []checks.KVMount{
		{Path: "secret/", Version: 2},
		{Path: "kv1/", Version: 2},
		{Path: "transit/", Version: 2},
		{Path: "secret/app/", Version: 2},
		{Path: "other/", Version: 2},
	}

	inventory, err := runFakeScan(t, fake, options)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	ages := inventory.Namespaces[0].KVAges
	if len(ages) != 1 || ages[0].Mount != "secret/" {
		t.Errorf("only secret/ is a KV v2 mount, got %+v", ages)
	}

	reasons := map[string]string{}
	for _, skipped := range inventory.Skipped {
		if skipped.Check != checks.CheckKVAge {
			t.Errorf("unexpected skipped check %+v", skipped)
		}
		reasons[skipped.Path] = skipped.Reason
	}
	expectedReasonParts := map[string]string{
		"kv1/":        "KV version 1",
		"transit/":    `type "transit"`,
		"secret/app/": "inside mount secret/",
		"other/":      "HTTP 403",
	}
	for path, part := range expectedReasonParts {
		if !strings.Contains(reasons[path], part) {
			t.Errorf("skipped reason for %s should contain %q, got %q", path, part, reasons[path])
		}
	}

	// Named mounts are checked one by one; the mount list is never read.
	for _, request := range fake.requests {
		if request == "GET  sys/internal/ui/mounts" {
			t.Errorf("named mounts must not trigger mount discovery")
		}
	}
}

func TestKVAgeOnlyDiscoveryFailureNamesTheFix(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("GET", "", "sys/internal/ui/mounts", 403, `{"errors":["permission denied"]}`)

	_, err := runFakeScan(t, fake, kvAgeOptions())
	if err == nil {
		t.Fatal("expected the scan to fail when mounts cannot be found")
	}
	if !strings.Contains(err.Error(), "--kv2-mount") {
		t.Errorf("the error should tell the user to name mounts with --kv2-mount, got %q", err.Error())
	}
}

func TestKVAgeOnlyNoMountsIsEmptyNotNull(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("GET", "", "sys/internal/ui/mounts", 200, `{"data":{"auth":{},"secret":{}}}`)

	inventory, err := runFakeScan(t, fake, kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if inventory.Namespaces[0].KVAges == nil || len(inventory.Namespaces[0].KVAges) != 0 {
		t.Errorf("expected an empty, non-null kv_ages list, got %+v", inventory.Namespaces[0].KVAges)
	}
}

func TestKVAgeOnlyRecordsEveryOtherCheckAsNotRequested(t *testing.T) {
	inventory, err := runFakeScan(t, newFakeVaultWithKVAges(), kvAgeOptions())
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	notRequested := map[string]bool{}
	for _, entry := range inventory.NotRequested {
		notRequested[entry.Check] = true
	}
	for _, check := range checks.All() {
		if !notRequested[check.Name] {
			t.Errorf("check %s should be listed as not requested", check.Name)
		}
	}
	if !notRequested[checks.CheckKVCount] {
		t.Errorf("kv_secret_count should be listed as not requested")
	}
}

func TestKVAgeOnlyUsesTheNamespaceHeader(t *testing.T) {
	fake := newFakeVaultWithKVAges()
	fake.set("GET", "team-a/", "sys/internal/ui/mounts", 200, `{"data":{"secret":{"kv/":{"type":"kv","options":{"version":"2"}}}}}`)
	fake.set("LIST", "team-a/", "kv/metadata", 200, `{"data":{"keys":["one"]}}`)
	fake.set("GET", "team-a/", "kv/metadata/one", 200, metadataBody("2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z", 1, "", false))

	options := kvAgeOptions()
	options.KVAgeNamespace = "team-a/"
	inventory, err := runFakeScan(t, fake, options)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	namespace := inventory.Namespaces[0]
	if namespace.Path != "team-a/" || len(namespace.KVAges) != 1 || len(namespace.KVAges[0].Secrets) != 1 {
		t.Errorf("expected one secret in team-a/kv/, got %+v", namespace)
	}
}

func TestBuildKVSecretAgeDeletionTime(t *testing.T) {
	now := mustTime(t, "2025-01-01T00:00:00Z")
	cases := []struct {
		name         string
		deletionTime string
		wantDeleted  bool
	}{
		{"no deletion time", "", false},
		{"deleted in the past", "2024-12-31T00:00:00Z", true},
		{"deleted exactly now", "2025-01-01T00:00:00Z", true},
		{"scheduled by delete_version_after", "2025-02-01T00:00:00Z", false},
	}
	for _, testCase := range cases {
		parsed := kvMetadataResponse{
			CreatedTime:    "2024-01-01T00:00:00Z",
			UpdatedTime:    "2024-01-01T00:00:00Z",
			CurrentVersion: 1,
			Versions:       map[string]kvVersionMetadata{"1": {DeletionTime: testCase.deletionTime}},
		}
		secret, err := buildKVSecretAge("path", parsed, now, "secret/")
		if err != nil {
			t.Errorf("%s: unexpected error %v", testCase.name, err)
			continue
		}
		if secret.CurrentVersionDeleted != testCase.wantDeleted {
			t.Errorf("%s: deleted = %v, want %v", testCase.name, secret.CurrentVersionDeleted, testCase.wantDeleted)
		}
	}
}

func TestBuildKVSecretAgeRejectsBadTimes(t *testing.T) {
	now := mustTime(t, "2025-01-01T00:00:00Z")
	badInputs := []kvMetadataResponse{
		{CreatedTime: "yesterday", UpdatedTime: "2024-01-01T00:00:00Z"},
		{CreatedTime: "2024-01-01T00:00:00Z", UpdatedTime: ""},
		{CreatedTime: "2024-01-01T00:00:00Z", UpdatedTime: "2024-01-01T00:00:00Z", CurrentVersion: 1,
			Versions: map[string]kvVersionMetadata{"1": {DeletionTime: "soon"}}},
	}
	for index, parsed := range badInputs {
		_, err := buildKVSecretAge("path", parsed, now, "secret/")
		if err == nil {
			t.Errorf("input %d: expected an error for an unreadable time", index)
			continue
		}
		if !strings.Contains(err.Error(), "KV mount secret/") {
			t.Errorf("input %d: error should name the mount, got %q", index, err.Error())
		}
	}
}

func mustTime(t *testing.T, text string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		t.Fatalf("bad test time %q: %v", text, err)
	}
	return parsed.UTC()
}
