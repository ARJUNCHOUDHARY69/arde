package org.arde.keycloak;

import org.jboss.logging.Logger;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * Utility to load environment variables from a .env file,
 * falling back gracefully to System.getenv, System.getProperty, or provided defaults.
 * Preserves 100% backward compatibility: if .env is missing, old logic and defaults remain intact.
 */
public final class ArdeEnvLoader {

    private static final Logger logger = Logger.getLogger(ArdeEnvLoader.class);
    private static final Map<String, String> ENV_CACHE = new HashMap<>();
    private static boolean loaded = false;

    private ArdeEnvLoader() {}

    /**
     * Initializes and loads key-value pairs from .env if found.
     */
    public static synchronized void init() {
        if (loaded) {
            return;
        }
        loaded = true;

        File envFile = findDotEnvFile();
        if (envFile == null || !envFile.exists() || !envFile.canRead()) {
            logger.debug(".env file not found or not readable, using System environment / default values.");
            return;
        }

        logger.infof("Loading configuration from .env file: %s", envFile.getAbsolutePath());
        try (BufferedReader reader = new BufferedReader(new FileReader(envFile, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int eqIdx = line.indexOf('=');
                if (eqIdx > 0) {
                    String key = line.substring(0, eqIdx).trim();
                    String val = line.substring(eqIdx + 1).trim();

                    // Strip surrounding quotes if present
                    if ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'"))) {
                        if (val.length() >= 2) {
                            val = val.substring(1, val.length() - 1);
                        }
                    }
                    ENV_CACHE.put(key, val);
                }
            }
        } catch (IOException e) {
            logger.warnf("Failed reading .env file: %s", e.getMessage());
        }
    }

    /**
     * Finds .env file by scanning current working directory, parents, and user directory.
     */
    private static File findDotEnvFile() {
        // 1. Explicit system property override: -Denv.file=/path/to/.env
        String explicitPath = System.getProperty("env.file");
        if (explicitPath != null && !explicitPath.isBlank()) {
            File f = new File(explicitPath);
            if (f.exists()) return f;
        }

        // 2. Check current working directory
        Path currentDir = Paths.get("").toAbsolutePath();
        File candidate = currentDir.resolve(".env").toFile();
        if (candidate.exists()) return candidate;

        // 3. Search up to 4 parent levels
        Path search = currentDir;
        for (int i = 0; i < 4 && search.getParent() != null; i++) {
            search = search.getParent();
            candidate = search.resolve(".env").toFile();
            if (candidate.exists()) return candidate;
        }

        // 4. Check user home or project common directory
        String userDir = System.getProperty("user.dir");
        if (userDir != null) {
            candidate = new File(userDir, ".env");
            if (candidate.exists()) return candidate;
        }

        // 5. Check hardcoded fallback path if applicable
        File defaultLocation = new File("C:\\Users\\arjun\\OneDrive\\Desktop\\main work\\.env");
        if (defaultLocation.exists()) return defaultLocation;

        return null;
    }

    /**
     * Retrieves the configuration value for a key with fallback order:
     * 1. System.getenv(key)
     * 2. .env file value
     * 3. System.getProperty(key)
     * 4. defaultValue (original logic fallback)
     */
    public static String get(String key, String defaultValue) {
        init();

        // 1. System environment variable (highest priority)
        String val = System.getenv(key);
        if (val != null && !val.isBlank()) {
            return val;
        }

        // 2. Value loaded from .env
        val = ENV_CACHE.get(key);
        if (val != null && !val.isBlank()) {
            return val;
        }

        // 3. Java System property (-Dkey=value)
        val = System.getProperty(key);
        if (val != null && !val.isBlank()) {
            return val;
        }

        // 4. Original hardcoded fallback
        return defaultValue;
    }

    /**
     * Retrieves an integer configuration value with fallback.
     */
    public static int getInt(String key, int defaultValue) {
        String val = get(key, null);
        if (val != null) {
            try {
                return Integer.parseInt(val.trim());
            } catch (NumberFormatException ignored) {}
        }
        return defaultValue;
    }
}
