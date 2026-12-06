package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func main() {
	versionPattern := regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	if (len(os.Args) != 3 && len(os.Args) != 4) || !versionPattern.MatchString(os.Args[2]) {
		fmt.Fprintln(os.Stderr, "usage: release-manifest DIRECTORY VERSION [MINIMUM_VERSION]")
		os.Exit(1)
	}
	minVersion := os.Args[2]
	if len(os.Args) == 4 {
		minVersion = os.Args[3]
	}
	if !versionPattern.MatchString(minVersion) || compareVersions(minVersion, os.Args[2]) > 0 {
		fmt.Fprintln(os.Stderr, "minimum version must not exceed the release version")
		os.Exit(1)
	}
	artifacts := map[string]any{}
	for platform, filename := range map[string]string{"linux-amd64": "nactcli", "windows-amd64": "nactcli.exe"} {
		data, err := os.ReadFile(filepath.Join(os.Args[1], filename))
		if err != nil || len(data) == 0 || len(data) > 32<<20 {
			fmt.Fprintln(os.Stderr, "invalid client build artifact")
			os.Exit(1)
		}
		digest := sha256.Sum256(data)
		artifacts[platform] = map[string]any{"filename": filename, "size": len(data), "sha256": hex.EncodeToString(digest[:])}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"version": os.Args[2], "minimum_version": minVersion, "artifacts": artifacts}); err != nil {
		os.Exit(1)
	}
}

func compareVersions(left, right string) int {
	a, b := strings.Split(left, "."), strings.Split(right, ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}
