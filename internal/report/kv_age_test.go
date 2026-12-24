package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfrappier/mitch/internal/drift"
	"github.com/jfrappier/mitch/internal/scan"
)

// kvAgeInventory returns a KV age scan started on 2026-01-01 with secrets
// updated 10, 45, 200, 365 and 800 days before it, in two mounts.
func kvAgeInventory() scan.Inventory {
	started := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	daysAgo := func(days int) time.Time {
		return started.Add(-time.Duration(days) * 24 * time.Hour)
	}

	return scan.Inventory{
		MitchVersion: "test",
		StartedAt:    started,
		FinishedAt:   started.Add(time.Second),
		VaultAddress: "http://127.0.0.1:8200",
		Health:       scan.Health{Version: "2.2.2"},
		Only:         scan.OnlyKVAge,
		NotRequested: []scan.NotRequestedCheck{{Check: "secrets_engines", Reason: "left out by --only kv-age"}},
		Skipped:      []scan.SkippedCheck{},
		Namespaces: []scan.NamespaceInventory{{
			Path:           "",
			SecretsEngines: []scan.Mount{},
			AuthMethods:    []scan.Mount{},
			ACLPolicies:    []scan.Policy{},
			KVCounts:       []scan.KVCount{{Mount: "secret/", KVVersion: 2, Secrets: 5, Folders: 1, Complete: true}},
			KVAges: []scan.KVAge{
				{
					Mount:         "secret/",
					SecretsListed: 5,
					Complete:      false,
					Secrets: []scan.KVSecretAge{
						{Path: "app/db", CreatedTime: daysAgo(900), UpdatedTime: daysAgo(800), CurrentVersion: 4},
						{Path: "app/api", CreatedTime: daysAgo(10), UpdatedTime: daysAgo(10), CurrentVersion: 1},
						{Path: "gone", CreatedTime: daysAgo(365), UpdatedTime: daysAgo(365), CurrentVersion: 2, CurrentVersionDeleted: true},
						{Path: "never", CreatedTime: daysAgo(45), UpdatedTime: daysAgo(45), CurrentVersion: 0},
					},
				},
				{
					Mount:         "team/",
					SecretsListed: 1,
					Complete:      true,
					Secrets: []scan.KVSecretAge{
						{Path: "x", CreatedTime: daysAgo(200), UpdatedTime: daysAgo(200), CurrentVersion: 3, CurrentVersionDestroyed: true},
					},
				},
			},
		}},
	}
}

func TestKVAgeBandsAndOldestFirst(t *testing.T) {
	built := Build("abcd", kvAgeInventory(), nil)
	if built.KVAge == nil {
		t.Fatal("expected a KV age section")
	}

	expectedMounts := []KVAgeMountRow{
		{Namespace: "(root)", Mount: "secret/", SecretsListed: 5, MetadataRead: 4, Under30Days: 1, From30To89Days: 1, From90To364Days: 0, Days365OrMore: 2, OldestAgeDays: 800, Complete: false},
		{Namespace: "(root)", Mount: "team/", SecretsListed: 1, MetadataRead: 1, From90To364Days: 1, OldestAgeDays: 200, Complete: true},
	}
	if len(built.KVAge.Mounts) != len(expectedMounts) {
		t.Fatalf("expected %d mount rows, got %+v", len(expectedMounts), built.KVAge.Mounts)
	}
	for index, want := range expectedMounts {
		if built.KVAge.Mounts[index] != want {
			t.Errorf("mount row %d:\ngot  %+v\nwant %+v", index, built.KVAge.Mounts[index], want)
		}
	}

	gotOrder := []string{}
	gotStates := []string{}
	for _, secret := range built.KVAge.Secrets {
		gotOrder = append(gotOrder, secret.Mount+secret.Path)
		gotStates = append(gotStates, secret.State)
	}
	wantOrder := "secret/app/db,secret/gone,team/x,secret/never,secret/app/api"
	if strings.Join(gotOrder, ",") != wantOrder {
		t.Errorf("expected oldest first %s, got %s", wantOrder, strings.Join(gotOrder, ","))
	}
	wantStates := "active,deleted,destroyed,no versions,active"
	if strings.Join(gotStates, ",") != wantStates {
		t.Errorf("expected states %s, got %s", wantStates, strings.Join(gotStates, ","))
	}
	if built.KVAge.Secrets[0].AgeDays != 800 {
		t.Errorf("expected the oldest secret to be 800 days old, got %d", built.KVAge.Secrets[0].AgeDays)
	}
}

func TestKVAgeMinAgeDaysFiltersOnlyTheList(t *testing.T) {
	built := BuildWithOptions("abcd", kvAgeInventory(), nil, Options{KVMinAgeDays: 365})

	if built.KVAge.MinAgeDays != 365 {
		t.Errorf("expected min_age_days 365, got %d", built.KVAge.MinAgeDays)
	}
	paths := []string{}
	for _, secret := range built.KVAge.Secrets {
		paths = append(paths, secret.Mount+secret.Path)
	}
	// 365 days old counts as "365 or more".
	if strings.Join(paths, ",") != "secret/app/db,secret/gone" {
		t.Errorf("expected only secrets 365+ days old, got %v", paths)
	}
	// The bands still count every secret.
	if built.KVAge.Mounts[0].MetadataRead != 4 || built.KVAge.Mounts[0].Under30Days != 1 {
		t.Errorf("the filter must not change the bands, got %+v", built.KVAge.Mounts[0])
	}
}

func TestKVAgeScanHasNoFindings(t *testing.T) {
	built := Build("abcd", kvAgeInventory(), nil)
	if len(built.Findings) != 0 {
		t.Errorf("a KV age scan reads no policies, so it must have no findings, got %+v", built.Findings)
	}
	if built.CountFindingsAtOrAbove("low") != 0 {
		t.Errorf("--fail-on must never trip on a KV age scan")
	}

	withRepo := Build("abcd", kvAgeInventory(), &drift.Repo{Path: "/tmp/checkout"})
	if !withRepo.Git.RepoGiven || withRepo.Git.Path != "/tmp/checkout" || len(withRepo.Git.NotCompared) != 1 {
		t.Errorf("--repo on a KV age scan should say nothing was compared, got %+v", withRepo.Git)
	}

	encoded, err := json.Marshal(built)
	if err != nil {
		t.Fatalf("encoding failed: %v", err)
	}
	withoutNullable := strings.NewReplacer(`"audit_devices":null`, "").Replace(string(encoded))
	if strings.Contains(withoutNullable, "null") {
		t.Errorf("unexpected null in:\n%s", encoded)
	}
}

func TestKVAgeAgeIsNeverNegative(t *testing.T) {
	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := ageInDays(started.Add(time.Hour), started); got != 0 {
		t.Errorf("a time after the scan started must count as 0 days, got %d", got)
	}
	if got := ageInDays(started.Add(-47*time.Hour), started); got != 1 {
		t.Errorf("47 hours is 1 whole day, got %d", got)
	}
}

func TestKVAgeMarkdownShowsOnlyKVAge(t *testing.T) {
	var markdown bytes.Buffer
	err := WriteMarkdown(&markdown, BuildWithOptions("abcd", kvAgeInventory(), nil, Options{KVMinAgeDays: 100}))
	if err != nil {
		t.Fatalf("writing Markdown failed: %v", err)
	}
	text := markdown.String()

	for _, expected := range []string{
		"Scan type: KV age only (--only kv-age)",
		"## Scan gaps",
		"## KV secret age",
		"| (root) | secret/ | 4 of 5 | 1 | 1 | 0 | 2 | 800 | no |",
		"### Secrets 100 days old or more",
		"| (root) | secret/ | app/db | 800 | 2023-10-24 | 2023-07-16 | 4 | active |",
		"| (root) | team/ | x | 200 |",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("Markdown is missing %q:\n%s", expected, text)
		}
	}
	for _, unexpected := range []string{"## Summary", "## Findings", "## Secrets engines", "app/api", "Sudo checks"} {
		if strings.Contains(text, unexpected) {
			t.Errorf("Markdown for a KV age scan should not contain %q:\n%s", unexpected, text)
		}
	}
}

func TestKVAgeMarkdownEmptyCases(t *testing.T) {
	inventory := kvAgeInventory()
	inventory.Namespaces[0].KVAges = []scan.KVAge{}

	var markdown bytes.Buffer
	err := WriteMarkdown(&markdown, Build("abcd", inventory, nil))
	if err != nil {
		t.Fatalf("writing Markdown failed: %v", err)
	}
	if !strings.Contains(markdown.String(), "No KV v2 mounts were read.") {
		t.Errorf("expected the no-mounts message:\n%s", markdown.String())
	}

	markdown.Reset()
	err = WriteMarkdown(&markdown, BuildWithOptions("abcd", kvAgeInventory(), nil, Options{KVMinAgeDays: 5000}))
	if err != nil {
		t.Fatalf("writing Markdown failed: %v", err)
	}
	if !strings.Contains(markdown.String(), "### Secrets 5000 days old or more\n\nNone.") {
		t.Errorf("expected an explicit None for an empty list:\n%s", markdown.String())
	}
}
