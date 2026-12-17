package com.acme.banking.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.stereotype.Service;

@Service
public class StatementDownloadService {
    private final Path baseDir;
    private final StatementPathHelper statementPathHelper;

    public StatementDownloadService(Path baseDir, StatementPathHelper statementPathHelper) {
        this.baseDir = baseDir;
        this.statementPathHelper = statementPathHelper;
    }

    /** Real CWE-22 Path Traversal vulnerability. */
    public String loadRawStatement(String fileName) throws IOException {
        Path target = baseDir.resolve(fileName);
        return Files.readString(target);
    }

    /** Intentional False Positive: protected via StatementPathHelper.resolveSafe -> PathSanitizer. */
    public String loadSafeStatement(String fileName) throws IOException {
        Path target = statementPathHelper.resolveSafe(baseDir, fileName);
        return Files.readString(target);
    }
}
