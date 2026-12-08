package org.arde.keycloak;

import org.arde.keycloak.model.ArdeUser;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialInputValidator;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStorageProvider;
import org.keycloak.storage.user.UserLookupProvider;
import org.keycloak.storage.user.UserQueryProvider;
import org.keycloak.storage.user.UserRegistrationProvider;
import org.keycloak.credential.CredentialInputUpdater;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

/**
 * ArDeSecurity User Storage Provider SPI.
 *
 * Connects Keycloak 26 federated identity management directly to the legacy MySQL 'ardesecurity' database.
 * Key capabilities:
 *   1. Zero Database Schema Changes: Federates users, credentials, and roles without modifying database tables.
 *   2. Dual-Mode Authentication: Supports both 40-character SHA-1 hex hashes and legacy plain-text fallback.
 *   3. Zero-Downtime Transparent Auto-Migration: Users with legacy plain-text passwords have their credentials
 *      transparently hashed to SHA-1 and updated in MySQL on first login.
 *   4. User Lifecycle Management: Provisions and cascades user additions, password resets, and user removals.
 */
public class ArdeUserStorageProvider implements
        UserStorageProvider,
        UserLookupProvider,
        UserQueryProvider,
        CredentialInputValidator,
        UserRegistrationProvider,
        CredentialInputUpdater {

    private static final Logger logger = Logger.getLogger(ArdeUserStorageProvider.class);

    private final KeycloakSession session;
    private final ComponentModel model;
    private final ArdeDbAdapter db;

    public ArdeUserStorageProvider(KeycloakSession session, ComponentModel model, ArdeDbAdapter db) {
        this.session = session;
        this.model = model;
        this.db = db;
    }

    public ArdeDbAdapter getDb() {
        return db;
    }

    // ─────────────────────────────────────────────────────────────
    // UserLookupProvider
    // ─────────────────────────────────────────────────────────────

    @Override
    public UserModel getUserById(RealmModel realm, String id) {
        logger.debugf("getUserById: %s", id);
        String externalId = StorageId.externalId(id);
        try {
            int empNumber = Integer.parseInt(externalId);
            ArdeUser user = db.findUserByEmpNumber(empNumber);
            if (user != null) {
                return new ArdeUserAdapter(session, realm, model, user, db);
            }
        } catch (NumberFormatException e) {
            logger.warnf("Invalid external id format: %s", externalId);
        }
        return null;
    }

    @Override
    public UserModel getUserByUsername(RealmModel realm, String username) {
        logger.debugf("getUserByUsername: %s", username);
        if (username == null || username.trim().isEmpty()) {
            return null;
        }

        // Try parsing username as EMPNUMBER first
        try {
            int empNumber = Integer.parseInt(username.trim());
            ArdeUser user = db.findUserByEmpNumber(empNumber);
            if (user != null) {
                return new ArdeUserAdapter(session, realm, model, user, db);
            }
        } catch (NumberFormatException ignored) {
            // Not a number, fallback to email lookup
        }

        // Fallback: try username match on USERNAME column
        ArdeUser userByUsername = db.findUserByUsername(username.trim());
        if (userByUsername != null) {
            return new ArdeUserAdapter(session, realm, model, userByUsername, db);
        }

        // Fallback: try email match if username was entered as email
        ArdeUser userByEmail = db.findUserByEmail(username.trim());
        if (userByEmail != null) {
            return new ArdeUserAdapter(session, realm, model, userByEmail, db);
        }

        return null;
    }

    @Override
    public UserModel getUserByEmail(RealmModel realm, String email) {
        logger.debugf("getUserByEmail: %s", email);
        if (email == null || email.trim().isEmpty()) {
            return null;
        }
        ArdeUser user = db.findUserByEmail(email.trim());
        if (user != null) {
            return new ArdeUserAdapter(session, realm, model, user, db);
        }
        return null;
    }

    // ─────────────────────────────────────────────────────────────
    // CredentialInputValidator
    // ─────────────────────────────────────────────────────────────

    @Override
    public boolean supportsCredentialType(String credentialType) {
        return PasswordCredentialModel.TYPE.equals(credentialType);
    }

    @Override
    public boolean isConfiguredFor(RealmModel realm, UserModel user, String credentialType) {
        return supportsCredentialType(credentialType) && getStoredPassword(user) != null;
    }

    @Override
    public boolean isValid(RealmModel realm, UserModel user, CredentialInput input) {
        if (!supportsCredentialType(input.getType())) {
            return false;
        }

        String storedPassword = getStoredPassword(user);
        if (storedPassword == null) {
            logger.warnf("No password stored in database for user %s", user.getUsername());
            return false;
        }

        String rawInput = input.getChallengeResponse();
        if (rawInput == null) {
            return false;
        }

        // Dual-mode verification: SHA-1 hex hash or legacy plaintext
        boolean valid = ArdePasswordEncoder.verify(rawInput, storedPassword);
        if (valid) {
            try {
                String externalId = StorageId.externalId(user.getId());
                int empNumber = Integer.parseInt(externalId);

                // Transparent on-the-fly migration:
                // If stored password was plaintext, hash to SHA-1 and save to MySQL immediately
                if (!ArdePasswordEncoder.isAlreadyHashed(storedPassword)) {
                    String sha1Hash = ArdePasswordEncoder.encodeSha1Hex(rawInput);
                    boolean migrated = db.updatePassword(empNumber, sha1Hash);
                    if (migrated) {
                        logger.infof("Transparently migrated user %s password to SHA-1 in MySQL", user.getUsername());
                        if (user instanceof ArdeUserAdapter) {
                            ((ArdeUserAdapter) user).getArdeUser().setPassword(sha1Hash);
                        }
                    }
                }

                db.updateLastLogin(empNumber);
            } catch (Exception ignored) {}
        } else {
            logger.warnf("Password validation failed for user %s", user.getUsername());
        }
        return valid;
    }

    private String getStoredPassword(UserModel user) {
        if (user instanceof ArdeUserAdapter) {
            return ((ArdeUserAdapter) user).getArdeUser().getPassword();
        }
        try {
            int empNumber = Integer.parseInt(user.getUsername());
            return db.getPassword(empNumber);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // ─────────────────────────────────────────────────────────────
    // UserRegistrationProvider (Phase 1: Create & Remove Users)
    // ─────────────────────────────────────────────────────────────

    @Override
    public UserModel addUser(RealmModel realm, String username) {
        logger.infof("addUser requested for username: %s in realm: %s", username, realm.getName());
        int empNumber;
        try {
            empNumber = Integer.parseInt(username);
        } catch (NumberFormatException e) {
            empNumber = db.getNextEmpNumber();
        }

        String email = username.contains("@") ? username : (username + "@arde.gov.in");
        String rawDefaultPassword = "Test@123";
        String sha1DefaultPassword = ArdePasswordEncoder.encodeSha1Hex(rawDefaultPassword);
        boolean created = db.createUser(empNumber, username, email, sha1DefaultPassword, "Registered via Keycloak Admin", true);
        if (!created) {
            logger.errorf("Failed to insert user %s into MySQL ardesecurity", username);
            return null;
        }

        ArdeUser newUser = new ArdeUser(
                empNumber,
                email,
                sha1DefaultPassword,
                true,
                false,
                null,
                username,
                new java.util.Date(),
                null,
                0
        );
        return new ArdeUserAdapter(session, realm, model, newUser, db);
    }

    @Override
    public boolean removeUser(RealmModel realm, UserModel user) {
        logger.infof("removeUser requested for: %s", user.getUsername());
        try {
            String externalId = StorageId.externalId(user.getId());
            int empNumber = Integer.parseInt(externalId);
            return db.deleteUser(empNumber);
        } catch (Exception e) {
            logger.errorf(e, "Error removing user %s", user.getUsername());
            return false;
        }
    }

    // ─────────────────────────────────────────────────────────────
    // CredentialInputUpdater (Phase 1: Password Updates)
    // ─────────────────────────────────────────────────────────────

    @Override
    public boolean updateCredential(RealmModel realm, UserModel user, CredentialInput input) {
        if (!supportsCredentialType(input.getType())) {
            return false;
        }
        if (PasswordCredentialModel.TYPE.equals(input.getType())) {
            try {
                String externalId = StorageId.externalId(user.getId());
                int empNumber = Integer.parseInt(externalId);
                String newRawPassword = input.getChallengeResponse();
                // Hash raw password with SHA-1 hex before storing in MySQL
                String sha1Password = ArdePasswordEncoder.encodeSha1Hex(newRawPassword);
                boolean ok = db.updatePassword(empNumber, sha1Password);
                if (ok && user instanceof ArdeUserAdapter) {
                    ((ArdeUserAdapter) user).getArdeUser().setPassword(sha1Password);
                }
                return ok;
            } catch (Exception e) {
                logger.errorf(e, "Error updating password for user %s", user.getUsername());
                return false;
            }
        }
        return false;
    }

    @Override
    public void disableCredentialType(RealmModel realm, UserModel user, String credentialType) {
        // No-op for Phase 1
    }

    @Override
    public Stream<String> getDisableableCredentialTypesStream(RealmModel realm, UserModel user) {
        return Stream.empty();
    }

    // ─────────────────────────────────────────────────────────────
    // UserQueryProvider
    // ─────────────────────────────────────────────────────────────

    @Override
    public int getUsersCount(RealmModel realm) {
        return db.countUsers();
    }

    @Override
    public Stream<UserModel> searchForUserStream(RealmModel realm, Map<String, String> params, Integer firstResult, Integer maxResults) {
        int first = firstResult != null ? firstResult : 0;
        int max = maxResults != null ? maxResults : 50;

        String search = params.get(UserModel.SEARCH);
        String username = params.get(UserModel.USERNAME);
        String email = params.get(UserModel.EMAIL);

        if (username != null) {
            UserModel u = getUserByUsername(realm, username);
            return u != null ? Stream.of(u) : Stream.empty();
        }

        if (email != null) {
            UserModel u = getUserByEmail(realm, email);
            return u != null ? Stream.of(u) : Stream.empty();
        }

        if (search != null && !search.trim().isEmpty()) {
            UserModel byUsername = getUserByUsername(realm, search.trim());
            if (byUsername != null) {
                return Stream.of(byUsername);
            }
        }

        return db.listUsers(first, max)
                .stream()
                .map(u -> (UserModel) new ArdeUserAdapter(session, realm, model, u, db));
    }

    @Override
    public Stream<UserModel> getRoleMembersStream(RealmModel realm, RoleModel role, Integer firstResult, Integer maxResults) {
        if (db == null || role == null) {
            return Stream.empty();
        }
        String roleName = role.getName();
        boolean isClientRole = role.isClientRole();
        String clientIdentifier = null;
        if (isClientRole && role.getContainer() instanceof ClientModel) {
            ClientModel client = (ClientModel) role.getContainer();
            clientIdentifier = client.getClientId();
        }

        List<Integer> empNumbers = db.findEmpNumbersByRole(roleName, clientIdentifier, isClientRole);
        int first = firstResult != null ? firstResult : 0;
        int max = maxResults != null && maxResults > 0 ? maxResults : Integer.MAX_VALUE;

        return empNumbers.stream()
                .skip(first)
                .limit(max)
                .map(db::findUserByEmpNumber)
                .filter(Objects::nonNull)
                .map(u -> (UserModel) new ArdeUserAdapter(session, realm, model, u, db));
    }

    public static Set<Integer> getActiveKeycloakGroupCodes(RealmModel realm) {
        Set<Integer> codes = new HashSet<>();
        codes.add(101); // Security
        codes.add(102); // Networking
        codes.add(103); // Applications
        codes.add(104); // Audit

        if (realm != null) {
            for (GroupModel gm : realm.getGroupsStream().toList()) {
                String codeAttr = gm.getFirstAttribute("group_code");
                if (codeAttr != null && !codeAttr.isBlank()) {
                    try {
                        codes.add(Integer.parseInt(codeAttr.trim()));
                    } catch (NumberFormatException ignored) {}
                }
            }
        }
        return codes;
    }

    @Override
    public Stream<UserModel> getGroupMembersStream(RealmModel realm, GroupModel group, Integer firstResult, Integer maxResults) {
        if (db == null || group == null) {
            return Stream.empty();
        }
        db.cleanupOrphanedGroups(getActiveKeycloakGroupCodes(realm));

        String groupCode = group.getFirstAttribute("group_code");
        String groupName = group.getName();

        List<Integer> empNumbers = db.findEmpNumbersByGroup(groupName, groupCode);
        int first = firstResult != null ? firstResult : 0;
        int max = maxResults != null && maxResults > 0 ? maxResults : Integer.MAX_VALUE;

        return empNumbers.stream()
                .skip(first)
                .limit(max)
                .map(db::findUserByEmpNumber)
                .filter(Objects::nonNull)
                .map(u -> (UserModel) new ArdeUserAdapter(session, realm, model, u, db));
    }

    @Override
    public Stream<UserModel> searchForUserByUserAttributeStream(RealmModel realm, String attrName, String attrValue) {
        if ("empNumber".equalsIgnoreCase(attrName) || "emp_number".equalsIgnoreCase(attrName)) {
            try {
                int emp = Integer.parseInt(attrValue);
                ArdeUser u = db.findUserByEmpNumber(emp);
                if (u != null) {
                    return Stream.of(new ArdeUserAdapter(session, realm, model, u, db));
                }
            } catch (NumberFormatException ignored) {}
        }
        return Stream.empty();
    }

    // ─────────────────────────────────────────────────────────────
    // UserStorageProvider Lifecycle
    // ─────────────────────────────────────────────────────────────

    @Override
    public void close() {
        if (db != null) {
            db.close();
        }
    }
}
