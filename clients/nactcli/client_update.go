package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gofrs/flock"
	"github.com/minio/selfupdate"
)

const maxClientBinarySize = 32 << 20

var releaseVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var releaseDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var updateAttempted atomic.Bool
var executableAtStartup, executableAtStartupError = os.Executable()

type clientUpdate struct {
	Reason     string `json:"reason"`
	Version    string `json:"version"`
	MinVersion string `json:"minimum_version"`
	Platform   string `json:"platform"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
}

func compareReleaseVersions(left, right string) (int, error) {
	a, b := releaseVersionPattern.FindStringSubmatch(left), releaseVersionPattern.FindStringSubmatch(right)
	if a == nil || b == nil {
		return 0, errors.New("invalid client release version")
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x < y {
			return -1, nil
		}
		if x > y {
			return 1, nil
		}
	}
	return 0, nil
}

func parseClientUpdate(value any, current, platform string) (*clientUpdate, error) {
	if value == nil {
		return nil, nil
	}
	raw, err := json.Marshal(value)
	var release clientUpdate
	if err != nil || json.Unmarshal(raw, &release) != nil {
		return nil, errors.New("invalid signed client update metadata")
	}
	if release.Reason != "FEATURE_UNSUPPORTED" {
		return nil, nil
	}
	comparison, err := compareReleaseVersions(release.Version, current)
	minComparison, minErr := compareReleaseVersions(release.MinVersion, current)
	minToLatest, rangeErr := compareReleaseVersions(release.MinVersion, release.Version)
	if err != nil || release.Platform != platform || release.Size < 1 || release.Size > maxClientBinarySize ||
		!releaseDigestPattern.MatchString(release.SHA256) || minErr != nil || rangeErr != nil || minToLatest > 0 {
		return nil, errors.New("invalid signed client update version, platform, size or digest")
	}
	if comparison <= 0 || minComparison <= 0 {
		return nil, nil
	}
	return &release, nil
}

func applyAdvertisedUpdate(bundle Bundle, value any) {
	if value == nil || !updateAttempted.CompareAndSwap(false, true) {
		return
	}
	release, err := parseClientUpdate(value, clientVersion, runtime.GOOS+"-"+runtime.GOARCH)
	if err == nil && release == nil {
		return
	}
	if err == nil {
		err = executableAtStartupError
	}
	if err == nil {
		var installed bool
		installed, err = installClientUpdate(executableAtStartup, *release, probeClientVersion,
			func() ([]byte, error) { return downloadClientUpdate(bundle, *release) })
		if installed {
			fmt.Printf("NACT client updated to %s; the next command will use this version.\n", release.Version)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "NACT client update failed; the accepted request will not be repeated:", sanitizeForTerminal(err.Error()))
	}
}

func downloadClientUpdate(bundle Bundle, release clientUpdate) ([]byte, error) {
	query := url.Values{"platform": {release.Platform}, "sha256": {release.SHA256}}
	request, _, err := newSignedAgentRequest(bundle, http.MethodGet, "/agent/client-binary?"+query.Encode(), nil, "")
	if err != nil {
		return nil, err
	}
	response, err := nactHTTPClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("client binary download returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, release.Size+1))
	if err != nil || int64(len(data)) != release.Size {
		return nil, errors.New("client binary download was incomplete or exceeded its signed size")
	}
	return data, nil
}

func probeClientVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, path, "--version")
	output := &versionOutput{}
	command.Stdout = output
	if err := command.Run(); err != nil || output.overflow {
		return "", errors.New("could not verify the executable release version")
	}
	version := strings.TrimSpace(output.buffer.String())
	if !releaseVersionPattern.MatchString(version) {
		return "", errors.New("the executable did not return a release version")
	}
	return version, nil
}

type versionOutput struct {
	buffer   bytes.Buffer
	overflow bool
}

func (output *versionOutput) Write(data []byte) (int, error) {
	if output.buffer.Len()+len(data) > 64 {
		output.overflow = true
		return 0, errors.New("executable version output exceeded its limit")
	}
	return output.buffer.Write(data)
}

func installClientUpdate(target string, release clientUpdate, probe func(string) (string, error), fetch func() ([]byte, error)) (bool, error) {
	parent, name := filepath.Dir(target), filepath.Base(target)
	for _, path := range []string{target, filepath.Join(parent, "."+name+".new"), filepath.Join(parent, "."+name+".old"), filepath.Join(parent, "."+name+".check-perm"), target + ".update.lock"} {
		info, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		if err == nil && !info.Mode().IsRegular() {
			return false, errors.New("refusing an update through a non-regular executable or staging path")
		}
	}
	lock := flock.New(target + ".update.lock")
	defer lock.Close()
	locked, err := lock.TryLock()
	if err != nil || !locked {
		return false, err
	}
	current, err := probe(target)
	if err != nil {
		return false, err
	}
	comparison, err := compareReleaseVersions(current, release.Version)
	if err != nil || comparison >= 0 {
		return false, err
	}
	options := selfupdate.Options{TargetPath: target, TargetMode: 0755}
	if err := options.CheckPermissions(); err != nil {
		return false, err
	}
	data, err := fetch()
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != release.Size || hex.EncodeToString(digest[:]) != release.SHA256 {
		return false, errors.New("the client binary did not match its authenticated size and SHA-256; nothing was installed")
	}
	stage, err := os.MkdirTemp(parent, ".nactcli-verify-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, name)
	if err := os.WriteFile(staged, data, 0700); err != nil {
		return false, err
	}
	version, err := probe(staged)
	if err != nil || version != release.Version {
		return false, errors.New("the authenticated binary has an unexpected release version; nothing was installed")
	}
	options.Checksum = digest[:]
	if err := selfupdate.Apply(bytes.NewReader(data), options); err != nil {
		if selfupdate.RollbackError(err) != nil {
			return false, errors.New("client replacement and rollback failed; ask the task owner to restore the executable from its .old file or task package")
		}
		return false, fmt.Errorf("client replacement failed; the original executable was retained: %w", err)
	}
	return true, nil
}
