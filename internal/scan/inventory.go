// Package scan reads a Vault cluster and builds an Inventory: a snapshot of
// its mounts, auth methods, plugins, policies, configuration and namespaces.
//
// The scan is read-only and never reads secret values.
package scan

import (
	"encoding/json"
	"time"
)

// Inventory is everything one scan found. It is what "mitch scan" prints as JSON.
type Inventory struct {
	// MitchVersion is the version of Mitch that ran the scan.
	MitchVersion string `json:"mitch_version"`

	// StartedAt and FinishedAt are when the scan ran, in UTC.
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`

	// VaultAddress is the Vault URL that was scanned.
	VaultAddress string `json:"vault_address"`

	// Health is the cluster's version, edition and seal status.
	Health Health `json:"health"`

	// SudoRequested is true when the scan ran with --sudo.
	SudoRequested bool `json:"sudo_requested"`

	// Only is "" for a full scan, or "kv-age" for "mitch scan --only kv-age".
	Only string `json:"only,omitempty"`

	// Preflight lists every grant the token was checked for, and the result.
	Preflight []PreflightResult `json:"preflight"`

	// Config is the sanitized server configuration, exactly as Vault returned it.
	Config json.RawMessage `json:"config,omitempty"`

	// VersionHistory lists every Vault version this cluster has run.
	VersionHistory []VersionHistoryEntry `json:"version_history"`

	// Plugins lists every plugin in the catalog.
	Plugins []Plugin `json:"plugins"`

	// PluginRuntimes lists container runtimes for plugins (only with --sudo).
	// null means "not collected"; an empty list means "collected, none found".
	PluginRuntimes []json.RawMessage `json:"plugin_runtimes"`

	// AuditDevices lists audit devices (only with --sudo).
	// null means "not collected"; an empty list means "collected, none found".
	AuditDevices []AuditDevice `json:"audit_devices"`

	// Namespaces holds the per-namespace results. The first entry is always
	// the root namespace, with path "".
	Namespaces []NamespaceInventory `json:"namespaces"`

	// Skipped lists checks that could not run, with the reason. A non-empty
	// list makes "mitch scan" exit with code 5 (partial scan).
	Skipped []SkippedCheck `json:"skipped"`

	// NotRequested lists checks that were left out on purpose, such as sudo
	// checks without --sudo. These do not change the exit code.
	NotRequested []NotRequestedCheck `json:"not_requested"`
}

// Health is the result of GET sys/health.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/health
type Health struct {
	Version     string `json:"version"`
	Enterprise  bool   `json:"enterprise"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Standby     bool   `json:"standby"`
	ClusterName string `json:"cluster_name"`
	ClusterID   string `json:"cluster_id"`
}

// PreflightResult says whether the token has the grant one check needs.
type PreflightResult struct {
	Check     string   `json:"check"`
	Namespace string   `json:"namespace"`
	Path      string   `json:"path"`
	Required  []string `json:"required"`
	Granted   []string `json:"granted"`
	Allowed   bool     `json:"allowed"`
}

// VersionHistoryEntry is one Vault version from LIST sys/version-history.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/version-history
type VersionHistoryEntry struct {
	Version            string `json:"version"`
	BuildDate          string `json:"build_date"`
	PreviousVersion    string `json:"previous_version"`
	TimestampInstalled string `json:"timestamp_installed"`
}

// Plugin is one entry from GET sys/plugins/catalog ("detailed" list).
// Docs: https://developer.hashicorp.com/vault/api-docs/system/plugins-catalog
type Plugin struct {
	Name              string `json:"name"`
	Type              string `json:"type"`
	Version           string `json:"version"`
	Builtin           bool   `json:"builtin"`
	DeprecationStatus string `json:"deprecation_status,omitempty"`
	OCIImage          string `json:"oci_image,omitempty"`
	Runtime           string `json:"runtime,omitempty"`

	// The fields below come from the sudo-only plugin detail read, and are
	// only filled for registered (not built-in) plugins when run with --sudo.
	SHA256  string   `json:"sha256,omitempty"`
	Command string   `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
}

// AuditDevice is one entry from GET sys/audit.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/audit
type AuditDevice struct {
	Path        string            `json:"path"`
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Local       bool              `json:"local"`
	Options     map[string]string `json:"options"`
}

// NamespaceInventory holds what Mitch found in one namespace.
type NamespaceInventory struct {
	// Path is the full namespace path, such as "team-a/". Root is "".
	Path string `json:"path"`

	SecretsEngines []Mount  `json:"secrets_engines"`
	AuthMethods    []Mount  `json:"auth_methods"`
	ACLPolicies    []Policy `json:"acl_policies"`

	// KVCounts has one entry per KV mount in this namespace.
	// null means "not collected" (counting was turned off, or the secrets
	// engines could not be read); an empty list means "no KV mounts".
	KVCounts []KVCount `json:"kv_counts"`

	// KVAges has one entry per KV v2 mount read by "mitch scan --only kv-age".
	// null means "not collected" (every other kind of scan); an empty list
	// means "no KV v2 mounts".
	KVAges []KVAge `json:"kv_ages"`
}

// KVAge is what the KV age scan found in one KV v2 mount: every secret's
// path, when it was created and when it last got a new version.
//
// Mitch reads this from each secret's metadata. It never reads secret values,
// and it does not keep custom_metadata or the created_by and last_updated_by
// fields (which name the Vault user who wrote the secret).
type KVAge struct {
	// Mount is the mount path, for example "secret/".
	Mount string `json:"mount"`

	// SecretsListed is the number of secret keys found by listing the mount.
	SecretsListed int `json:"secrets_listed"`

	// Secrets has one entry per secret whose metadata was read, sorted by path.
	Secrets []KVSecretAge `json:"secrets"`

	// Complete is false when some folders could not be listed or some
	// metadata could not be read. The reason is in the inventory's "skipped"
	// list.
	Complete bool `json:"complete"`
}

// KVSecretAge is the metadata Mitch keeps for one KV v2 secret.
// Docs: https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-metadata
type KVSecretAge struct {
	// Path is the secret's path inside the mount, for example "app/db".
	Path string `json:"path"`

	// CreatedTime is when the secret's first version was written.
	CreatedTime time.Time `json:"created_time"`

	// UpdatedTime is when the secret's newest version was written. Vault only
	// changes it when a new version is written: editing metadata (such as
	// custom_metadata or max_versions) or deleting a version leaves it alone.
	UpdatedTime time.Time `json:"updated_time"`

	// CurrentVersion is the newest version number. 0 means metadata was
	// created for this path but no version was ever written.
	CurrentVersion int `json:"current_version"`

	// CurrentVersionDeleted is true when the newest version is soft-deleted
	// (it can still be undeleted). CurrentVersionDestroyed is true when it
	// was destroyed for good.
	CurrentVersionDeleted   bool `json:"current_version_deleted"`
	CurrentVersionDestroyed bool `json:"current_version_destroyed"`
}

// KVCount is how many secrets and folders one KV mount holds.
//
// Mitch finds these by listing key names, folder by folder. It never reads
// secret values, and it does not record key or folder names.
type KVCount struct {
	// Mount is the mount path, for example "secret/".
	Mount string `json:"mount"`

	// KVVersion is 1 or 2.
	KVVersion int `json:"kv_version"`

	// Secrets is the number of keys found. For KV v2 this includes secrets
	// whose versions were all deleted but whose metadata still exists.
	Secrets int `json:"secrets"`

	// Folders is the number of folders found under the mount.
	Folders int `json:"folders"`

	// Complete is false when part of the mount could not be listed, for
	// example because the policy does not cover it. The counts are then a
	// lower bound, and the reason is in the inventory's "skipped" list.
	Complete bool `json:"complete"`
}

// Mount is one secrets engine or auth method, from GET sys/mounts or GET sys/auth.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/mounts
type Mount struct {
	Path                  string            `json:"path"`
	Type                  string            `json:"type"`
	Description           string            `json:"description"`
	Accessor              string            `json:"accessor"`
	UUID                  string            `json:"uuid"`
	Local                 bool              `json:"local"`
	SealWrap              bool              `json:"seal_wrap"`
	ExternalEntropyAccess bool              `json:"external_entropy_access"`
	Options               map[string]string `json:"options"`
	Config                MountConfig       `json:"config"`
	PluginVersion         string            `json:"plugin_version"`
	RunningPluginVersion  string            `json:"running_plugin_version"`
	RunningSHA256         string            `json:"running_sha256"`
	DeprecationStatus     string            `json:"deprecation_status,omitempty"`
}

// MountConfig is the "config" object of a mount. TTLs are in seconds.
// Vault leaves the optional settings out when they are not set, and so does
// Mitch, so scans saved before these fields existed read the same way.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/mounts and
// https://developer.hashicorp.com/vault/api-docs/system/auth
type MountConfig struct {
	DefaultLeaseTTL int64  `json:"default_lease_ttl"`
	MaxLeaseTTL     int64  `json:"max_lease_ttl"`
	ForceNoCache    bool   `json:"force_no_cache"`
	TokenType       string `json:"token_type,omitempty"`

	// ListingVisibility is "unauth" when the mount is listed in the UI
	// without a token, or empty ("hidden").
	ListingVisibility string `json:"listing_visibility,omitempty"`
	// PassthroughRequestHeaders are request headers Vault passes to the plugin.
	PassthroughRequestHeaders []string `json:"passthrough_request_headers,omitempty"`
	// AllowedResponseHeaders are response headers the plugin may set.
	AllowedResponseHeaders []string `json:"allowed_response_headers,omitempty"`
	// AuditNonHMACRequestKeys and AuditNonHMACResponseKeys are request and
	// response keys written to audit logs in clear text instead of hashed.
	AuditNonHMACRequestKeys  []string `json:"audit_non_hmac_request_keys,omitempty"`
	AuditNonHMACResponseKeys []string `json:"audit_non_hmac_response_keys,omitempty"`
	// AllowedManagedKeys are Enterprise managed keys the mount may use.
	AllowedManagedKeys []string `json:"allowed_managed_keys,omitempty"`
	// DelegatedAuthAccessors are auth method accessors the mount may delegate
	// authentication to.
	DelegatedAuthAccessors []string `json:"delegated_auth_accessors,omitempty"`
	// IdentityTokenKey is the key that signs plugin workload identity tokens.
	IdentityTokenKey string `json:"identity_token_key,omitempty"`
}

// Policy is one ACL policy and its HCL text.
// Docs: https://developer.hashicorp.com/vault/api-docs/system/policies
type Policy struct {
	Name string `json:"name"`
	Text string `json:"policy"`
}

// SkippedCheck is a check that could not run.
type SkippedCheck struct {
	Check     string `json:"check"`
	Namespace string `json:"namespace"`
	Path      string `json:"path"`

	// HTTPStatus is Vault's status code, or 0 when the check was skipped
	// because preflight showed the token lacks the grant.
	HTTPStatus int `json:"http_status"`

	Reason   string `json:"reason"`
	NextStep string `json:"next_step"`
}

// NotRequestedCheck is a check left out on purpose.
type NotRequestedCheck struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}
