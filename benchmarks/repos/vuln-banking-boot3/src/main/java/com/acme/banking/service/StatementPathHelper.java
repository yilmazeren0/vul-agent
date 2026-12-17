package com.acme.banking.service;

import com.acme.banking.security.PathSanitizer;
import java.nio.file.Path;
import org.springframework.stereotype.Component;

@Component
public class StatementPathHelper {
    public Path resolveSafe(Path baseDir, String fileName) {
        return PathSanitizer.resolveUnderRoot(baseDir, fileName);
    }
}
