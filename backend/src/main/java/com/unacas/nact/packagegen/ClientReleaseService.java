package com.unacas.nact.packagegen;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.unacas.nact.common.ApiException;
import java.io.InputStream;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

@Service
public class ClientReleaseService {
    private static final Map<String, String> FILES = Map.of(
            "linux-amd64", "nactcli", "windows-amd64", "nactcli.exe");
    private static final Pattern VERSION = Pattern.compile("(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})");
    public static final long MAX_BINARY_SIZE = 32L * 1024 * 1024;
    private final Path directory;
    private final ObjectMapper json;
    private volatile Snapshot cached;

    public ClientReleaseService(ObjectMapper json,
            @Value("${nact.package.nactcli-resource-path:./resources/nactcli}") String directory) {
        this.json = json;
        this.directory = Path.of(directory).toAbsolutePath().normalize();
    }

    public Map<String, Object> available(String userAgent, String platform) {
        if (userAgent == null || !userAgent.startsWith("nactcli/") || !FILES.containsKey(Objects.toString(platform, ""))) return null;
        String current = userAgent.substring("nactcli/".length());
        if (!validVersion(current)) return null;
        try {
            Snapshot release = snapshot();
            if (release == null || compareVersions(current, release.minVersion()) >= 0) return null;
            Artifact artifact = release.artifacts().get(platform);
            return Map.of("reason", "FEATURE_UNSUPPORTED", "version", release.version(),
                    "minimum_version", release.minVersion(), "platform", platform,
                    "sha256", artifact.sha256(), "size", artifact.size());
        } catch (Exception error) {
            return null;
        }
    }

    public Artifact binary(String platform, String expectedHash) {
        if (!FILES.containsKey(Objects.toString(platform, "")) || expectedHash == null
                || !expectedHash.matches("[0-9a-f]{64}")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_CLIENT_UPDATE", "Invalid client update resource.");
        }
        try {
            Snapshot release = snapshot();
            if (release == null) throw new IllegalStateException();
            Artifact artifact = release.artifacts().get(platform);
            if (!artifact.sha256().equals(expectedHash)) {
                throw new ApiException(HttpStatus.CONFLICT, "CLIENT_RELEASE_CHANGED", "The client release changed; retry on the next command.");
            }
            return artifact;
        } catch (ApiException error) {
            throw error;
        } catch (Exception error) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "CLIENT_RELEASE_UNAVAILABLE", "The client update resource is unavailable.");
        }
    }

    private synchronized Snapshot snapshot() throws Exception {
        Path manifest = directory.resolve("release.json");
        if (!Files.exists(manifest, LinkOption.NOFOLLOW_LINKS)) return null;
        List<Path> paths = List.of(manifest, directory.resolve("nactcli"), directory.resolve("nactcli.exe"));
        List<Stamp> before = stamps(paths);
        if (Files.size(manifest) > 8192) throw new IllegalStateException();
        byte[] manifestBytes;
        try (InputStream input = Files.newInputStream(manifest)) {
            manifestBytes = input.readNBytes(8193);
        }
        if (manifestBytes.length > 8192) throw new IllegalStateException();
        if (cached != null && before.equals(cached.stamps()) && Arrays.equals(manifestBytes, cached.manifest())) return cached;
        var data = json.readTree(manifestBytes);
        String version = data.path("version").asText();
        String minVersion = data.path("minimum_version").asText();
        if (!validVersion(version) || !validVersion(minVersion) || compareVersions(minVersion, version) > 0
                || !data.path("artifacts").isObject()
                || data.path("artifacts").size() != FILES.size()) throw new IllegalStateException();
        Map<String, Artifact> artifacts = new HashMap<>();
        for (var entry : FILES.entrySet()) {
            var metadata = data.path("artifacts").path(entry.getKey());
            Path path = directory.resolve(entry.getValue());
            String hash = metadata.path("sha256").asText();
            long size = metadata.path("size").asLong(-1);
            if (!entry.getValue().equals(metadata.path("filename").asText())
                    || !metadata.path("size").isIntegralNumber() || !metadata.path("size").canConvertToLong()
                    || size < 1 || size > MAX_BINARY_SIZE || size != Files.size(path)
                    || !hash.matches("[0-9a-f]{64}")) throw new IllegalStateException();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream input = Files.newInputStream(path)) {
                byte[] buffer = new byte[65536];
                for (int read; (read = input.read(buffer)) != -1;) digest.update(buffer, 0, read);
            }
            if (!HexFormat.of().formatHex(digest.digest()).equals(hash)) throw new IllegalStateException();
            artifacts.put(entry.getKey(), new Artifact(path, entry.getValue(), size, hash));
        }
        if (!before.equals(stamps(paths))) throw new IllegalStateException();
        cached = new Snapshot(version, minVersion, Map.copyOf(artifacts), before, manifestBytes);
        return cached;
    }

    private static List<Stamp> stamps(List<Path> paths) throws Exception {
        List<Stamp> result = new ArrayList<>();
        for (Path path : paths) {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isRegularFile()) throw new IllegalStateException();
            result.add(new Stamp(attributes.lastModifiedTime(), attributes.size(), attributes.fileKey()));
        }
        return List.copyOf(result);
    }

    static boolean validVersion(String version) {
        return version != null && version.length() <= 32 && VERSION.matcher(version).matches();
    }

    static int compareVersions(String left, String right) {
        if (!validVersion(left) || !validVersion(right)) throw new IllegalArgumentException();
        String[] a = left.split("\\."), b = right.split("\\.");
        for (int index = 0; index < 3; index++) {
            int comparison = Integer.compare(Integer.parseInt(a[index]), Integer.parseInt(b[index]));
            if (comparison != 0) return comparison;
        }
        return 0;
    }

    public record Artifact(Path path, String filename, long size, String sha256) {}
    private record Stamp(java.nio.file.attribute.FileTime modified, long size, Object key) {}
    private record Snapshot(String version, String minVersion, Map<String, Artifact> artifacts, List<Stamp> stamps, byte[] manifest) {}
}
