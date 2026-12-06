package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/flock"
)

func testRelease(data []byte) clientUpdate {
	digest := sha256.Sum256(data)
	return clientUpdate{Reason: "FEATURE_UNSUPPORTED", Version: "1.0.1", MinVersion: "1.0.1", Platform: "linux-amd64", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(data))}
}

func TestClientUpdateOnlyForRequiredFeatureVersion(t *testing.T) {
	base := testRelease([]byte("binary"))
	for _, test := range []struct {
		name    string
		mutate  func(*clientUpdate)
		current string
		want    bool
		invalid bool
	}{
		{"required", func(*clientUpdate) {}, "1.0.0", true, false},
		{"current", func(*clientUpdate) {}, "1.0.1", false, false},
		{"newer local", func(*clientUpdate) {}, "1.1.0", false, false},
		{"optional patch", func(r *clientUpdate) { r.MinVersion = "1.0.0" }, "1.0.0", false, false},
		{"other reason", func(r *clientUpdate) { r.Reason = "NEW_VERSION" }, "1.0.0", false, false},
		{"wrong platform", func(r *clientUpdate) { r.Platform = "windows-amd64" }, "1.0.0", false, true},
		{"wrong digest", func(r *clientUpdate) { r.SHA256 = "bad" }, "1.0.0", false, true},
		{"huge", func(r *clientUpdate) { r.Size = maxClientBinarySize + 1 }, "1.0.0", false, true},
		{"zero", func(r *clientUpdate) { r.Size = 0 }, "1.0.0", false, true},
		{"invalid version", func(r *clientUpdate) { r.Version = "01.0.1" }, "1.0.0", false, true},
		{"invalid range", func(r *clientUpdate) { r.MinVersion = "1.0.2" }, "1.0.0", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			release := base
			test.mutate(&release)
			got, err := parseClientUpdate(release, test.current, "linux-amd64")
			if (err != nil) != test.invalid || (got != nil) != test.want {
				t.Fatalf("got=%v err=%v", got, err)
			}
		})
	}
	if comparison, err := compareReleaseVersions("1.10.0", "1.9.99"); err != nil || comparison <= 0 {
		t.Fatal("version comparison is not numeric")
	}
}

func TestInstallClientUpdatePreservesOriginalOnFailure(t *testing.T) {
	for _, failure := range []string{"download", "truncated", "digest", "version"} {
		t.Run(failure, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "nactcli")
			if err := os.WriteFile(target, []byte("original"), 0700); err != nil {
				t.Fatal(err)
			}
			release := testRelease([]byte("updated"))
			installed, err := installClientUpdate(target, release, func(path string) (string, error) {
				if path == target {
					return "1.0.0", nil
				}
				if failure == "version" {
					return "1.0.9", nil
				}
				return "1.0.1", nil
			}, func() ([]byte, error) {
				switch failure {
				case "download":
					return nil, errors.New("network unavailable")
				case "truncated":
					return []byte("up"), nil
				case "digest":
					return []byte("altered"), nil
				}
				return []byte("updated"), nil
			})
			if err == nil || installed {
				t.Fatal("invalid release was installed")
			}
			data, _ := os.ReadFile(target)
			if string(data) != "original" {
				t.Fatal("original executable changed")
			}
		})
	}
}

func TestInstallClientUpdateAndConcurrentVersionGuard(t *testing.T) {
	target := filepath.Join(t.TempDir(), "nactcli")
	if err := os.WriteFile(target, []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	release := testRelease([]byte("updated"))
	fetches := 0
	fetch := func() ([]byte, error) { fetches++; return []byte("updated"), nil }
	lock := flock.New(target + ".update.lock")
	defer lock.Close()
	if ok, err := lock.TryLock(); err != nil || !ok {
		t.Fatal(err)
	}
	installed, err := installClientUpdate(target, release, func(string) (string, error) { t.Fatal("lock did not protect update"); return "", nil }, fetch)
	if err != nil || installed || fetches != 0 {
		t.Fatal("busy update should be skipped")
	}
	if err := lock.Unlock(); err != nil {
		t.Fatal(err)
	}
	installed, err = installClientUpdate(target, release, func(string) (string, error) { return "1.1.0", nil }, fetch)
	if err != nil || installed || fetches != 0 {
		t.Fatal("newer on-disk client was downgraded")
	}
	installed, err = installClientUpdate(target, release, func(path string) (string, error) {
		if path == target {
			return "1.0.0", nil
		}
		return "1.0.1", nil
	}, fetch)
	if err != nil || !installed || fetches != 1 {
		t.Fatalf("update failed: %v", err)
	}
	data, _ := os.ReadFile(target)
	if string(data) != "updated" {
		t.Fatal("update was not committed")
	}
}

func TestInstallClientUpdateRejectsSymlinkPaths(t *testing.T) {
	for _, suffix := range []string{"target", ".new", ".old", ".check-perm", ".update.lock"} {
		t.Run(suffix, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "nactcli")
			victim := filepath.Join(dir, "victim")
			if err := os.WriteFile(victim, []byte("private"), 0600); err != nil {
				t.Fatal(err)
			}
			path := target
			if suffix != "target" {
				if err := os.WriteFile(target, []byte("old"), 0700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(dir, ".nactcli"+suffix)
				if suffix == ".update.lock" {
					path = target + suffix
				}
			}
			if err := os.Symlink(victim, path); err != nil {
				t.Skip(err)
			}
			if _, err := installClientUpdate(target, testRelease([]byte("new")), nil, nil); err == nil {
				t.Fatal("symlink accepted")
			}
			data, _ := os.ReadFile(victim)
			if string(data) != "private" {
				t.Fatal("symlink target changed")
			}
		})
	}
}

func TestClientUpdateDownloadUsesAuthenticatedFixedEndpoint(t *testing.T) {
	data := []byte("verified binary")
	release := testRelease(data)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/client-binary" || r.URL.Query().Get("sha256") != release.SHA256 || r.URL.Query().Get("platform") != release.Platform {
			t.Error("wrong download resource")
		}
		if r.Header.Get("X-NACT-Signature") == "" {
			t.Error("download was not authenticated")
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	raw, _ := signedTestBundleWithMutation(t, "Ed25519", server.URL+"/api", "task_0123456789abcdef0123456789abcdef", intPointer(1), func(*Bundle) {})
	var bundle Bundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		t.Fatal(err)
	}
	got, err := downloadClientUpdate(bundle, release)
	if err != nil || string(got) != string(data) {
		t.Fatalf("download failed: %v", err)
	}
	release.Size--
	if _, err := downloadClientUpdate(bundle, release); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestVersionOutputIsBounded(t *testing.T) {
	var output versionOutput
	if _, err := output.Write([]byte(strings.Repeat("x", 65))); err == nil || !output.overflow || output.buffer.Len() != 0 {
		t.Fatal("unbounded version output")
	}
}
