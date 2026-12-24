package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfrappier/mitch/internal/checks"
	"github.com/jfrappier/mitch/internal/logging"
	"github.com/jfrappier/mitch/internal/vaultclient"
)

// The KV age scan ("mitch scan --only kv-age") reads the metadata of every
// secret in KV version 2 mounts, to report when each secret was created and
// when it last got a new version.
//
// It runs on its own, with its own small policy (see checks.RenderKVAgePolicy):
// list and read on <mount>/metadata/*, and nothing else. So it does not call
// sys/mounts or sys/capabilities-self, which that policy does not grant.
//
// Docs:
//
//	List secrets:         https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#list-secrets
//	Read secret metadata: https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-metadata
//	Find mounts:          https://developer.hashicorp.com/vault/api-docs/system/internal-ui-mounts

// uiMount is one mount as sys/internal/ui/mounts describes it. Only the
// fields Mitch needs are decoded.
type uiMount struct {
	Path    string            `json:"path"`
	Type    string            `json:"type"`
	Options map[string]string `json:"options"`
}

// isKVVersion2 reports whether the mount is a KV version 2 mount.
func (m uiMount) isKVVersion2() bool {
	return m.Type == "kv" && m.Options["version"] == "2"
}

// runKVAgeOnly runs the KV age scan in one namespace and adds the result to
// the inventory as that namespace's only entry.
func (s *Scanner) runKVAgeOnly(ctx context.Context) error {
	namespace := s.options.KVAgeNamespace
	s.recordNotRequestedForKVAge()

	var mounts []checks.KVMount
	var err error
	if len(s.options.KVAgeMounts) > 0 {
		mounts, err = s.verifyKVAgeMounts(ctx, namespace, s.options.KVAgeMounts)
	} else {
		mounts, err = s.discoverKVv2Mounts(ctx, namespace)
	}
	if err != nil {
		return err
	}

	namespaceInventory := NamespaceInventory{
		Path:           namespace,
		SecretsEngines: []Mount{},
		AuthMethods:    []Mount{},
		ACLPolicies:    []Policy{},
		KVCounts:       []KVCount{},
		KVAges:         []KVAge{},
	}

	for _, mount := range mounts {
		age, count, err := s.readKVAges(ctx, namespace, mount)
		if err != nil {
			return err
		}
		namespaceInventory.KVAges = append(namespaceInventory.KVAges, age)
		namespaceInventory.KVCounts = append(namespaceInventory.KVCounts, count)
	}

	s.inventory.Namespaces = append(s.inventory.Namespaces, namespaceInventory)
	return nil
}

// recordNotRequestedForKVAge lists every other check as left out on purpose,
// so a report never mistakes a KV age scan for a full one.
func (s *Scanner) recordNotRequestedForKVAge() {
	reason := "left out by --only kv-age"

	s.inventory.NotRequested = append(s.inventory.NotRequested, NotRequestedCheck{
		Check:  checks.CheckKVCount,
		Reason: reason + " (KV v2 secrets are still counted while reading their metadata; KV v1 mounts are not)",
	})
	for _, check := range checks.All() {
		s.inventory.NotRequested = append(s.inventory.NotRequested, NotRequestedCheck{
			Check:  check.Name,
			Reason: reason,
		})
	}
}

// discoverKVv2Mounts finds every KV version 2 mount the token can see, using
// GET sys/internal/ui/mounts. With a token, that endpoint lists every mount
// the token has any capability inside, so it needs no sys/ grant.
//
// Vault marks this endpoint as internal, with no promise that it stays the
// same between versions. The vault CLI uses it for "vault kv" commands.
// If it fails, the error tells the user to name the mounts with --kv2-mount.
func (s *Scanner) discoverKVv2Mounts(ctx context.Context, namespace string) ([]checks.KVMount, error) {
	response, err := s.client.Read(ctx, "find_kv_mounts", namespace, "sys/internal/ui/mounts")
	if err != nil {
		return nil, fmt.Errorf("cannot find KV v2 mounts in namespace %s: %w; name them instead with --kv2-mount",
			namespaceLabel(namespace), err)
	}

	var parsed struct {
		Secret map[string]uiMount `json:"secret"`
	}
	err = json.Unmarshal(response.Data, &parsed)
	if err != nil {
		return nil, fmt.Errorf("cannot find KV v2 mounts in namespace %s: sys/internal/ui/mounts returned unexpected JSON: %w; name them instead with --kv2-mount",
			namespaceLabel(namespace), err)
	}

	mounts := []checks.KVMount{}
	for _, mountPath := range sortedKeys(parsed.Secret) {
		if parsed.Secret[mountPath].isKVVersion2() {
			mounts = append(mounts, checks.KVMount{Path: mountPath, Version: 2})
		}
	}

	if len(mounts) == 0 {
		s.logger.Warn("the token cannot see any KV v2 mount; there is nothing to read",
			logging.FieldOperation, "find_kv_mounts",
			"namespace", namespaceLabel(namespace),
			"next_step", `attach the policy from "mitch policy --kv-age --kv2-mount <mount>", or name the mounts with --kv2-mount`,
		)
	} else {
		s.logger.Info("found KV v2 mounts",
			logging.FieldOperation, "find_kv_mounts",
			"namespace", namespaceLabel(namespace),
			"mounts", len(mounts),
		)
	}

	return mounts, nil
}

// verifyKVAgeMounts checks each mount the user named with --kv2-mount, using
// GET sys/internal/ui/mounts/<mount>. A mount that is missing, is not KV
// version 2, or that the token cannot see is recorded as skipped, with the
// reason, and left out.
func (s *Scanner) verifyKVAgeMounts(ctx context.Context, namespace string, requested []checks.KVMount) ([]checks.KVMount, error) {
	verified := []checks.KVMount{}

	for _, mount := range requested {
		response, err := s.client.Read(ctx, "check_kv_mount", namespace, "sys/internal/ui/mounts/"+mount.Path)
		if err != nil {
			requestError, isRequestError := vaultclient.AsRequestError(err)
			isClientError := isRequestError && requestError.StatusCode >= 400 && requestError.StatusCode < 500
			if !isClientError {
				return nil, fmt.Errorf("scan stopped while checking KV mount %s: %w", mount.Path, err)
			}
			s.inventory.Skipped = append(s.inventory.Skipped, SkippedCheck{
				Check:      checks.CheckKVAge,
				Namespace:  namespace,
				Path:       mount.Path,
				HTTPStatus: requestError.StatusCode,
				Reason:     "cannot check that this is a KV v2 mount: " + requestError.Summary(),
				NextStep:   "check the mount path is right, then " + kvAgeNextStep(mount),
			})
			continue
		}

		var found uiMount
		err = json.Unmarshal(response.Data, &found)
		if err != nil {
			return nil, fmt.Errorf("checking KV mount %s: sys/internal/ui/mounts returned unexpected JSON: %w", mount.Path, err)
		}

		reason := ""
		switch {
		case found.Path != "" && found.Path != mount.Path:
			reason = fmt.Sprintf("%s is inside mount %s, not a mount itself", mount.Path, found.Path)
		case found.Type != "kv":
			reason = fmt.Sprintf("mount is type %q, not a KV mount", found.Type)
		case !found.isKVVersion2():
			reason = "mount is KV version 1, which keeps no metadata (no created or updated times)"
		}
		if reason != "" {
			s.inventory.Skipped = append(s.inventory.Skipped, SkippedCheck{
				Check:      checks.CheckKVAge,
				Namespace:  namespace,
				Path:       mount.Path,
				HTTPStatus: 0,
				Reason:     reason,
				NextStep:   "pass the path of a KV version 2 mount to --kv2-mount",
			})
			continue
		}

		verified = append(verified, mount)
	}

	return verified, nil
}

// readKVAges lists every secret in one KV v2 mount and reads its metadata.
// It returns the ages and, since the walk counts keys anyway, the count.
//
// It sends one GET per secret, one at a time, so the load on Vault stays low
// but big mounts take a while. A folder or secret that fails with HTTP 4xx is
// counted and the walk carries on; anything else stops the scan.
func (s *Scanner) readKVAges(ctx context.Context, namespace string, mount checks.KVMount) (KVAge, KVCount, error) {
	age := KVAge{Mount: mount.Path, Secrets: []KVSecretAge{}, Complete: true}
	count := KVCount{Mount: mount.Path, KVVersion: mount.Version, Complete: true}
	startTime := time.Now()

	failedReads := 0
	var firstReadFailure *vaultclient.RequestError

	// readOne is called by the walk for every secret it finds.
	readOne := func(secretPath string) error {
		secret, err := s.readKVSecretMetadata(ctx, namespace, mount, secretPath)
		if err != nil {
			requestError, isRequestError := vaultclient.AsRequestError(err)
			isClientError := isRequestError && requestError.StatusCode >= 400 && requestError.StatusCode < 500
			if !isClientError {
				return err
			}
			failedReads++
			if firstReadFailure == nil {
				firstReadFailure = requestError
			}
			return nil
		}
		age.Secrets = append(age.Secrets, secret)
		return nil
	}

	walk, err := s.walkKVKeys(ctx, namespace, mount, readOne)
	age.SecretsListed = walk.Secrets
	count.Secrets = walk.Secrets
	count.Folders = walk.Folders
	if err != nil {
		return age, count, fmt.Errorf("scan stopped while reading secret metadata in KV mount %s: %w", mount.Path, err)
	}

	if walk.FailedFolders > 0 {
		age.Complete = false
		count.Complete = false
		s.recordKVFailure(checks.CheckKVAge, namespace, mount, walk.FailedFolders, walk.ListRequests, walk.FirstFailure)
	}
	if failedReads > 0 {
		age.Complete = false
		s.recordKVMetadataFailure(namespace, mount, failedReads, walk.Secrets, firstReadFailure)
	}

	sort.Slice(age.Secrets, func(first int, second int) bool {
		return age.Secrets[first].Path < age.Secrets[second].Path
	})

	s.logger.Info("read secret metadata in KV mount",
		logging.FieldOperation, "read_kv_ages",
		"namespace", namespaceLabel(namespace),
		"mount", mount.Path,
		"secrets", walk.Secrets,
		"metadata_read", len(age.Secrets),
		"failed_reads", failedReads,
		"failed_folders", walk.FailedFolders,
		"complete", age.Complete,
		logging.FieldDurationMS, time.Since(startTime).Milliseconds(),
	)

	return age, count, nil
}

// kvMetadataResponse is the part of GET <mount>/metadata/<path> that Mitch
// keeps. Every other field, including custom_metadata, created_by and
// last_updated_by, is never decoded, so it never reaches the inventory.
type kvMetadataResponse struct {
	CreatedTime    string                       `json:"created_time"`
	UpdatedTime    string                       `json:"updated_time"`
	CurrentVersion int                          `json:"current_version"`
	Versions       map[string]kvVersionMetadata `json:"versions"`
}

// kvVersionMetadata is the part of one version's metadata that Mitch keeps.
type kvVersionMetadata struct {
	DeletionTime string `json:"deletion_time"`
	Destroyed    bool   `json:"destroyed"`
}

// readKVSecretMetadata reads one secret's metadata. The secret's path never
// appears in logs or errors; "<mount>metadata/<redacted>" is shown instead.
func (s *Scanner) readKVSecretMetadata(ctx context.Context, namespace string, mount checks.KVMount, secretPath string) (KVSecretAge, error) {
	metadataPath := checks.KVMetadataPath(mount, secretPath)
	displayPath := checks.KVMetadataPath(mount, redactedFolder)

	response, err := s.client.ReadRedacted(ctx, "read_kv_metadata", namespace, metadataPath, displayPath)
	if err != nil {
		return KVSecretAge{}, err
	}

	var parsed kvMetadataResponse
	err = json.Unmarshal(response.Data, &parsed)
	if err != nil {
		return KVSecretAge{}, fmt.Errorf("reading metadata in KV mount %s returned unexpected JSON: %w", mount.Path, err)
	}

	return buildKVSecretAge(secretPath, parsed, s.inventory.StartedAt, mount.Path)
}

// buildKVSecretAge turns one metadata response into the entry Mitch keeps.
// now is the scan's start time, used to tell whether a version's deletion
// time has already passed. Vault sends deletion_time "" when none is set,
// and a future time when delete_version_after will delete it later.
func buildKVSecretAge(secretPath string, parsed kvMetadataResponse, now time.Time, mountPath string) (KVSecretAge, error) {
	createdTime, err := parseVaultTime(parsed.CreatedTime)
	if err != nil {
		return KVSecretAge{}, fmt.Errorf("metadata in KV mount %s has an unreadable created_time: %w", mountPath, err)
	}
	updatedTime, err := parseVaultTime(parsed.UpdatedTime)
	if err != nil {
		return KVSecretAge{}, fmt.Errorf("metadata in KV mount %s has an unreadable updated_time: %w", mountPath, err)
	}

	secret := KVSecretAge{
		Path:           secretPath,
		CreatedTime:    createdTime,
		UpdatedTime:    updatedTime,
		CurrentVersion: parsed.CurrentVersion,
	}

	current, found := parsed.Versions[strconv.Itoa(parsed.CurrentVersion)]
	if found {
		secret.CurrentVersionDestroyed = current.Destroyed
		if current.DeletionTime != "" {
			deletionTime, err := parseVaultTime(current.DeletionTime)
			if err != nil {
				return KVSecretAge{}, fmt.Errorf("metadata in KV mount %s has an unreadable deletion_time: %w", mountPath, err)
			}
			secret.CurrentVersionDeleted = !deletionTime.After(now)
		}
	}

	return secret, nil
}

// parseVaultTime reads a time as Vault writes it, such as
// "2018-03-22T02:24:06.945319214Z", and returns it in UTC.
func parseVaultTime(text string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(text))
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not an RFC 3339 time", text)
	}
	return parsed.UTC(), nil
}

// recordKVMetadataFailure adds one skipped entry for a mount where some
// secrets' metadata could not be read.
func (s *Scanner) recordKVMetadataFailure(namespace string, mount checks.KVMount, failedReads int, secretsListed int, firstFailure *vaultclient.RequestError) {
	nextStep := firstFailure.NextStep
	if firstFailure.StatusCode == http.StatusForbidden {
		nextStep = kvAgeNextStep(mount)
	}

	s.inventory.Skipped = append(s.inventory.Skipped, SkippedCheck{
		Check:      checks.CheckKVAge,
		Namespace:  namespace,
		Path:       checks.KVPolicyPath(mount),
		HTTPStatus: firstFailure.StatusCode,
		Reason: fmt.Sprintf("metadata of %d of %d secrets could not be read, so the list is incomplete; first failure: %s",
			failedReads, secretsListed, firstFailure.Summary()),
		NextStep: nextStep,
	})
}

// kvAgeNextStep tells the user how to grant what the KV age scan needs on
// one mount.
func kvAgeNextStep(mount checks.KVMount) string {
	return fmt.Sprintf(`run "mitch policy --kv-age --kv2-mount %s" and attach the printed %s policy to the token`,
		mount.Path, checks.KVAgePolicyName)
}
