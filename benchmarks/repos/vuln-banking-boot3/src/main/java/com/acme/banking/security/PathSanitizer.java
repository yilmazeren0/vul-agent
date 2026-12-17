package com.acme.banking.security;

import java.net.URI;
import java.nio.file.Path;
import java.util.Set;
import java.util.regex.Pattern;

public final class PathSanitizer {
    private PathSanitizer() {}

    public static Path resolveUnderRoot(Path baseDir, String userPath) {
        if (userPath == null || userPath.isBlank()) {
            throw new SecurityException("Empty path rejected");
        }
        Path base = baseDir.toAbsolutePath().normalize();
        Path resolved = base.resolve(userPath).normalize();
        if (!resolved.startsWith(base)) {
            throw new SecurityException("Path traversal blocked: " + userPath);
        }
        return resolved;
    }
}
