package report

import (
	"sort"
	"time"

	"github.com/jfrappier/mitch/internal/scan"
)

// hoursPerDay converts a duration to whole days.
const hoursPerDay = 24

// Secret states shown in the KV age report.
const (
	kvStateActive     = "active"
	kvStateDeleted    = "deleted"
	kvStateDestroyed  = "destroyed"
	kvStateNoVersions = "no versions"
)

// KVAgeSection is the KV age part of a report, from "mitch scan --only kv-age".
//
// A secret's age is the number of whole days between its last update (when
// its newest version was written) and when the scan started. It is measured
// from the scan, not from today, so a report on an old scan never changes.
type KVAgeSection struct {
	// MinAgeDays is the --kv-min-age-days filter. Secrets lists only secrets
	// at least this many days old; 0 lists every secret.
	MinAgeDays int `json:"min_age_days"`

	// Mounts has one row per KV v2 mount, with every secret counted in its
	// age band, whatever MinAgeDays is.
	Mounts []KVAgeMountRow `json:"mounts"`

	// Secrets lists each secret at least MinAgeDays old, oldest first.
	Secrets []KVSecretRow `json:"secrets"`
}

// KVAgeMountRow sums up the ages of the secrets in one KV v2 mount.
type KVAgeMountRow struct {
	Namespace string `json:"namespace"`
	Mount     string `json:"mount"`

	// SecretsListed is how many secrets the mount listing found;
	// MetadataRead is how many of them Mitch could read the metadata of.
	SecretsListed int `json:"secrets_listed"`
	MetadataRead  int `json:"metadata_read"`

	// The age bands, by days since the last update. Together they add up to
	// MetadataRead.
	Under30Days     int `json:"under_30_days"`
	From30To89Days  int `json:"from_30_to_89_days"`
	From90To364Days int `json:"from_90_to_364_days"`
	Days365OrMore   int `json:"days_365_or_more"`

	// OldestAgeDays is the age of the secret updated longest ago; 0 when
	// no metadata was read.
	OldestAgeDays int `json:"oldest_age_days"`

	// Complete is false when part of the mount could not be read; the reason
	// is in the report's "skipped" list.
	Complete bool `json:"complete"`
}

// KVSecretRow is one secret in the KV age report.
type KVSecretRow struct {
	Namespace string `json:"namespace"`
	Mount     string `json:"mount"`
	// Path is the secret's path inside the mount.
	Path           string    `json:"path"`
	CreatedTime    time.Time `json:"created_time"`
	UpdatedTime    time.Time `json:"updated_time"`
	AgeDays        int       `json:"age_days"`
	CurrentVersion int       `json:"current_version"`
	// State is "active", "deleted" (newest version soft-deleted),
	// "destroyed" (newest version destroyed) or "no versions" (metadata
	// exists but no version was ever written).
	State string `json:"state"`
}

// addKVAges builds the KV age section from every namespace that has one.
// It stays nil when the scan did not read KV ages.
func addKVAges(built *Report, inventory scan.Inventory, minAgeDays int) {
	for _, namespace := range inventory.Namespaces {
		// null means the KV age scan did not run in this namespace.
		if namespace.KVAges == nil {
			continue
		}
		if built.KVAge == nil {
			built.KVAge = &KVAgeSection{MinAgeDays: minAgeDays, Mounts: []KVAgeMountRow{}, Secrets: []KVSecretRow{}}
		}

		label := namespaceLabel(namespace.Path)
		for _, mount := range namespace.KVAges {
			mountRow := KVAgeMountRow{
				Namespace:     label,
				Mount:         mount.Mount,
				SecretsListed: mount.SecretsListed,
				MetadataRead:  len(mount.Secrets),
				Complete:      mount.Complete,
			}

			for _, secret := range mount.Secrets {
				ageDays := ageInDays(secret.UpdatedTime, inventory.StartedAt)
				addToAgeBand(&mountRow, ageDays)
				if ageDays > mountRow.OldestAgeDays {
					mountRow.OldestAgeDays = ageDays
				}

				if ageDays < minAgeDays {
					continue
				}
				built.KVAge.Secrets = append(built.KVAge.Secrets, KVSecretRow{
					Namespace:      label,
					Mount:          mount.Mount,
					Path:           secret.Path,
					CreatedTime:    secret.CreatedTime,
					UpdatedTime:    secret.UpdatedTime,
					AgeDays:        ageDays,
					CurrentVersion: secret.CurrentVersion,
					State:          secretState(secret),
				})
			}

			built.KVAge.Mounts = append(built.KVAge.Mounts, mountRow)
		}
	}

	if built.KVAge != nil {
		sortOldestFirst(built.KVAge.Secrets)
	}
}

// ageInDays is the number of whole days from updated to scanStarted.
// A time after the scan started (clock skew) counts as 0 days.
func ageInDays(updated time.Time, scanStarted time.Time) int {
	elapsed := scanStarted.Sub(updated)
	if elapsed < 0 {
		return 0
	}
	return int(elapsed.Hours() / hoursPerDay)
}

// addToAgeBand counts one secret in the band its age falls in.
func addToAgeBand(row *KVAgeMountRow, ageDays int) {
	switch {
	case ageDays < 30:
		row.Under30Days++
	case ageDays < 90:
		row.From30To89Days++
	case ageDays < 365:
		row.From90To364Days++
	default:
		row.Days365OrMore++
	}
}

// secretState describes the newest version of a secret in one word.
func secretState(secret scan.KVSecretAge) string {
	switch {
	case secret.CurrentVersion == 0:
		return kvStateNoVersions
	case secret.CurrentVersionDestroyed:
		return kvStateDestroyed
	case secret.CurrentVersionDeleted:
		return kvStateDeleted
	default:
		return kvStateActive
	}
}

// sortOldestFirst sorts secrets by age, oldest first. Secrets of the same
// age are sorted by namespace, mount and path, so the order never changes.
func sortOldestFirst(secrets []KVSecretRow) {
	sort.SliceStable(secrets, func(first int, second int) bool {
		a := secrets[first]
		b := secrets[second]
		if !a.UpdatedTime.Equal(b.UpdatedTime) {
			return a.UpdatedTime.Before(b.UpdatedTime)
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Mount != b.Mount {
			return a.Mount < b.Mount
		}
		return a.Path < b.Path
	})
}
