package org.arde.keycloak;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Password encoder and verifier implementing standard SHA-1 hexadecimal hashing.
 * Provides dual-mode verification and constant-time string comparison to prevent timing attacks.
 * Matches MySQL SHA1('...') output identically (40 lowercase hex characters).
 */
public final class ArdePasswordEncoder {

    private ArdePasswordEncoder() {}

    /**
     * Computes the 40-character lowercase hexadecimal SHA-1 hash of the given raw password.
     * Matches MySQL SELECT SHA1('...') exactly.
     *
     * @param rawPassword The cleartext password
     * @return 40-character lowercase hex string
     */
    public static String encodeSha1Hex(String rawPassword) {
        if (rawPassword == null) {
            return null;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] digest = md.digest(rawPassword.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(40);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 algorithm not available in JVM", e);
        }
    }

    /**
     * Constant-time string comparison to prevent side-channel timing attacks.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Verifies raw password input against the stored database value.
     * Supports:
     * 1. Standard 40-char SHA-1 hex hash (case-insensitive)
     * 2. Legacy plaintext fallback for unmigrated accounts
     *
     * @param rawInput Raw password entered by user
     * @param storedPassword Password currently stored in MySQL
     * @return true if credentials match
     */
    public static boolean verify(String rawInput, String storedPassword) {
        if (rawInput == null || storedPassword == null) {
            return false;
        }

        // 1. If stored password is a 40-character hex hash, verify via SHA-1
        if (isAlreadyHashed(storedPassword)) {
            String computed = encodeSha1Hex(rawInput);
            return constantTimeEquals(computed, storedPassword.toLowerCase());
        }

        // 2. Fallback: legacy plaintext verification for accounts not yet migrated
        return constantTimeEquals(rawInput, storedPassword);
    }

    /**
     * Checks if the stored password string is already a 40-character SHA-1 hex hash.
     */
    public static boolean isAlreadyHashed(String storedPassword) {
        if (storedPassword == null || storedPassword.length() != 40) {
            return false;
        }
        return storedPassword.matches("^[0-9a-fA-F]{40}$");
    }
}
