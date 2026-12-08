package org.arde.keycloak;

import org.arde.keycloak.model.ArdeAppRole;
import org.arde.keycloak.model.ArdeGroupRole;
import org.arde.keycloak.model.ArdeOrgRole;
import org.arde.keycloak.model.ArdeUser;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.*;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.adapter.AbstractUserAdapterFederatedStorage;
import org.jboss.logging.Logger;

import java.util.*;
import java.util.stream.Stream;

/**
 * Keycloak UserModel adapter wrapping the DB user record.
 */
public class ArdeUserAdapter extends AbstractUserAdapterFederatedStorage {

    private static final Logger logger = Logger.getLogger(ArdeUserAdapter.class);
    private final ArdeUser user;
    private final String keycloakId;
    private final ArdeDbAdapter db;

    public ArdeUserAdapter(KeycloakSession session, RealmModel realm, ComponentModel model, ArdeUser user) {
        this(session, realm, model, user, null);
    }

    public ArdeUserAdapter(KeycloakSession session, RealmModel realm, ComponentModel model, ArdeUser user, ArdeDbAdapter db) {
        super(session, realm, model);
        this.user = user;
        this.db = db;
        this.keycloakId = StorageId.keycloakId(model, String.valueOf(user.getEmpNumber()));
    }

    @Override
    public String getId() {
        return keycloakId;
    }

    @Override
    public String getUsername() {
        return user.getUsername() != null && !user.getUsername().isBlank()
                ? user.getUsername()
                : String.valueOf(user.getEmpNumber());
    }

    @Override
    public void setUsername(String username) {
        if (username != null && !username.isBlank() && !username.equals(user.getUsername())) {
            if (db != null && db.updateUsername(user.getEmpNumber(), username)) {
                user.setUsername(username);
            }
        }
    }

    @Override
    public String getEmail() {
        return user.getEmail();
    }

    @Override
    public void setEmail(String email) {
        if (email != null && !email.equals(user.getEmail())) {
            if (db != null && db.updateEmail(user.getEmpNumber(), email)) {
                user.setEmail(email);
            }
        }
    }

    @Override
    public String getFirstName() {
        return "Employee";
    }

    @Override
    public void setFirstName(String firstName) {
        // First name is federated
    }

    @Override
    public String getLastName() {
        return String.valueOf(user.getEmpNumber());
    }

    @Override
    public void setLastName(String lastName) {
        // Last name is federated
    }

    @Override
    public Stream<String> getRequiredActionsStream() {
        return Stream.empty();
    }

    @Override
    public boolean isEnabled() {
        return user.isActive() && !user.isLockedOut();
    }

    @Override
    public void setEnabled(boolean enabled) {
        if (db != null && db.updateStatus(user.getEmpNumber(), enabled)) {
            user.setActive(enabled);
            user.setLockedOut(!enabled);
        }
    }

    @Override
    public boolean isEmailVerified() {
        return true;
    }

    @Override
    public void setEmailVerified(boolean verified) {
        // Read-only SPI for Phase 1
    }

    @Override
    public Long getCreatedTimestamp() {
        return user.getCreationDate() != null ? user.getCreationDate().getTime() : null;
    }

    @Override
    public void setCreatedTimestamp(Long timestamp) {
        // Read-only SPI for Phase 1
    }

    @Override
    public String getFirstAttribute(String name) {
        if ("empNumber".equalsIgnoreCase(name) || "emp_number".equalsIgnoreCase(name)) {
            return String.valueOf(user.getEmpNumber());
        }
        if ("email".equalsIgnoreCase(name)) {
            return user.getEmail();
        }
        if ("firstName".equalsIgnoreCase(name)) {
            return "Employee";
        }
        if ("lastName".equalsIgnoreCase(name)) {
            return String.valueOf(user.getEmpNumber());
        }
        if ("applicationName".equalsIgnoreCase(name) || "application_name".equalsIgnoreCase(name) || "APPLICATIONNAME".equalsIgnoreCase(name)) {
            return user.getApplicationName();
        }
        if ("comments".equalsIgnoreCase(name) || "COMMENTS".equalsIgnoreCase(name)) {
            return user.getComments();
        }
        if ("passwordQuestion".equalsIgnoreCase(name) || "password_question".equalsIgnoreCase(name) || "PASSWORDQUESTION".equalsIgnoreCase(name)) {
            return user.getPasswordQuestion();
        }
        if ("passwordAnswer".equalsIgnoreCase(name) || "password_answer".equalsIgnoreCase(name) || "PASSWORDANSWER".equalsIgnoreCase(name) || "department".equalsIgnoreCase(name)) {
            return user.getPasswordAnswer();
        }
        if ("isApproved".equalsIgnoreCase(name) || "is_approved".equalsIgnoreCase(name) || "IS_APPROVED".equalsIgnoreCase(name)) {
            return String.valueOf(user.isApproved());
        }
        return super.getFirstAttribute(name);
    }

    @Override
    public Stream<String> getAttributeStream(String name) {
        if ("empNumber".equalsIgnoreCase(name) || "emp_number".equalsIgnoreCase(name)) {
            return Stream.of(String.valueOf(user.getEmpNumber()));
        }
        if ("email".equalsIgnoreCase(name)) {
            return user.getEmail() != null ? Stream.of(user.getEmail()) : Stream.empty();
        }
        if ("firstName".equalsIgnoreCase(name)) {
            return Stream.of("Employee");
        }
        if ("lastName".equalsIgnoreCase(name)) {
            return Stream.of(String.valueOf(user.getEmpNumber()));
        }
        if ("applicationName".equalsIgnoreCase(name) || "application_name".equalsIgnoreCase(name) || "APPLICATIONNAME".equalsIgnoreCase(name)) {
            return user.getApplicationName() != null ? Stream.of(user.getApplicationName()) : Stream.empty();
        }
        if ("comments".equalsIgnoreCase(name) || "COMMENTS".equalsIgnoreCase(name)) {
            return user.getComments() != null ? Stream.of(user.getComments()) : Stream.empty();
        }
        if ("passwordQuestion".equalsIgnoreCase(name) || "password_question".equalsIgnoreCase(name) || "PASSWORDQUESTION".equalsIgnoreCase(name)) {
            return user.getPasswordQuestion() != null ? Stream.of(user.getPasswordQuestion()) : Stream.empty();
        }
        if ("passwordAnswer".equalsIgnoreCase(name) || "password_answer".equalsIgnoreCase(name) || "PASSWORDANSWER".equalsIgnoreCase(name) || "department".equalsIgnoreCase(name)) {
            return user.getPasswordAnswer() != null ? Stream.of(user.getPasswordAnswer()) : Stream.empty();
        }
        if ("isApproved".equalsIgnoreCase(name) || "is_approved".equalsIgnoreCase(name) || "IS_APPROVED".equalsIgnoreCase(name)) {
            return Stream.of(String.valueOf(user.isApproved()));
        }
        return super.getAttributeStream(name);
    }

    @Override
    public Map<String, List<String>> getAttributes() {
        Map<String, List<String>> attrs = new HashMap<>(super.getAttributes());
        attrs.put("empNumber", List.of(String.valueOf(user.getEmpNumber())));
        attrs.put("firstName", List.of("Employee"));
        attrs.put("lastName", List.of(String.valueOf(user.getEmpNumber())));
        if (user.getEmail() != null) {
            attrs.put("email", List.of(user.getEmail()));
        }
        if (user.getApplicationName() != null) {
            attrs.put("applicationName", List.of(user.getApplicationName()));
        }
        if (user.getComments() != null) {
            attrs.put("comments", List.of(user.getComments()));
        }
        if (user.getPasswordQuestion() != null) {
            attrs.put("passwordQuestion", List.of(user.getPasswordQuestion()));
        }
        if (user.getPasswordAnswer() != null) {
            attrs.put("passwordAnswer", List.of(user.getPasswordAnswer()));
            attrs.put("department", List.of(user.getPasswordAnswer()));
        }
        attrs.put("isApproved", List.of(String.valueOf(user.isApproved())));
        return attrs;
    }

    @Override
    public void setSingleAttribute(String name, String value) {
        if (UserModel.EMAIL.equalsIgnoreCase(name)) {
            setEmail(value);
        } else if (UserModel.USERNAME.equalsIgnoreCase(name)) {
            setUsername(value);
        } else if ("enabled".equalsIgnoreCase(name)) {
            setEnabled(Boolean.parseBoolean(value));
        } else if ("applicationName".equalsIgnoreCase(name) || "application_name".equalsIgnoreCase(name) || "APPLICATIONNAME".equalsIgnoreCase(name)) {
            if (db != null && db.updateApplicationName(user.getEmpNumber(), value)) {
                user.setApplicationName(value);
            }
        } else if ("comments".equalsIgnoreCase(name) || "COMMENTS".equalsIgnoreCase(name)) {
            if (db != null && db.updateComments(user.getEmpNumber(), value)) {
                user.setComments(value);
            }
        } else if ("passwordQuestion".equalsIgnoreCase(name) || "password_question".equalsIgnoreCase(name) || "PASSWORDQUESTION".equalsIgnoreCase(name)) {
            if (db != null && db.updatePasswordQuestion(user.getEmpNumber(), value)) {
                user.setPasswordQuestion(value);
            }
        } else if ("passwordAnswer".equalsIgnoreCase(name) || "password_answer".equalsIgnoreCase(name) || "PASSWORDANSWER".equalsIgnoreCase(name) || "department".equalsIgnoreCase(name)) {
            if (db != null && db.updatePasswordAnswer(user.getEmpNumber(), value)) {
                user.setPasswordAnswer(value);
            }
        } else if ("isApproved".equalsIgnoreCase(name) || "is_approved".equalsIgnoreCase(name) || "IS_APPROVED".equalsIgnoreCase(name)) {
            boolean approved = "1".equals(value) || "true".equalsIgnoreCase(value) || "Y".equalsIgnoreCase(value);
            if (db != null && db.updateApproved(user.getEmpNumber(), approved)) {
                user.setApproved(approved);
            }
        } else if ("empNumber".equalsIgnoreCase(name) || "emp_number".equalsIgnoreCase(name)) {
            // Read-only primary key
        } else {
            super.setSingleAttribute(name, value);
        }
    }

    @Override
    public void setAttribute(String name, List<String> values) {
        if (UserModel.EMAIL.equalsIgnoreCase(name) && values != null && !values.isEmpty()) {
            setEmail(values.get(0));
        } else if (UserModel.USERNAME.equalsIgnoreCase(name) && values != null && !values.isEmpty()) {
            setUsername(values.get(0));
        } else if ("enabled".equalsIgnoreCase(name) && values != null && !values.isEmpty()) {
            setEnabled(Boolean.parseBoolean(values.get(0)));
        } else if (("applicationName".equalsIgnoreCase(name) || "application_name".equalsIgnoreCase(name) || "APPLICATIONNAME".equalsIgnoreCase(name)) && values != null && !values.isEmpty()) {
            setSingleAttribute("applicationName", values.get(0));
        } else if (("comments".equalsIgnoreCase(name) || "COMMENTS".equalsIgnoreCase(name)) && values != null && !values.isEmpty()) {
            setSingleAttribute("comments", values.get(0));
        } else if (("passwordQuestion".equalsIgnoreCase(name) || "password_question".equalsIgnoreCase(name) || "PASSWORDQUESTION".equalsIgnoreCase(name)) && values != null && !values.isEmpty()) {
            setSingleAttribute("passwordQuestion", values.get(0));
        } else if (("passwordAnswer".equalsIgnoreCase(name) || "password_answer".equalsIgnoreCase(name) || "PASSWORDANSWER".equalsIgnoreCase(name) || "department".equalsIgnoreCase(name)) && values != null && !values.isEmpty()) {
            setSingleAttribute("passwordAnswer", values.get(0));
        } else if (("isApproved".equalsIgnoreCase(name) || "is_approved".equalsIgnoreCase(name) || "IS_APPROVED".equalsIgnoreCase(name)) && values != null && !values.isEmpty()) {
            setSingleAttribute("isApproved", values.get(0));
        } else {
            super.setAttribute(name, values);
        }
    }

    @Override
    public void removeAttribute(String name) {
        if ("applicationName".equalsIgnoreCase(name) || "application_name".equalsIgnoreCase(name) || "APPLICATIONNAME".equalsIgnoreCase(name)) {
            if (db != null && db.updateApplicationName(user.getEmpNumber(), null)) {
                user.setApplicationName(null);
            }
        } else if ("comments".equalsIgnoreCase(name) || "COMMENTS".equalsIgnoreCase(name)) {
            if (db != null && db.updateComments(user.getEmpNumber(), null)) {
                user.setComments(null);
            }
        } else if ("passwordQuestion".equalsIgnoreCase(name) || "password_question".equalsIgnoreCase(name) || "PASSWORDQUESTION".equalsIgnoreCase(name)) {
            if (db != null && db.updatePasswordQuestion(user.getEmpNumber(), null)) {
                user.setPasswordQuestion(null);
            }
        } else if ("passwordAnswer".equalsIgnoreCase(name) || "password_answer".equalsIgnoreCase(name) || "PASSWORDANSWER".equalsIgnoreCase(name) || "department".equalsIgnoreCase(name)) {
            if (db != null && db.updatePasswordAnswer(user.getEmpNumber(), null)) {
                user.setPasswordAnswer(null);
            }
        } else if ("isApproved".equalsIgnoreCase(name) || "is_approved".equalsIgnoreCase(name) || "IS_APPROVED".equalsIgnoreCase(name)) {
            if (db != null && db.updateApproved(user.getEmpNumber(), false)) {
                user.setApproved(false);
            }
        } else {
            super.removeAttribute(name);
        }
    }

    @Override
    public Stream<RoleModel> getRoleMappingsStream() {
        Stream<RoleModel> defaultRoles = super.getRoleMappingsStream();
        if (db == null) {
            return defaultRoles;
        }

        List<RoleModel> allRoles = new ArrayList<>();

        // 1. Layer 2: Organizational Roles (Realm Roles) + Auto-cascade to matching Application Roles
        List<ArdeOrgRole> orgRoles = db.getOrgRoles(user.getEmpNumber());
        for (ArdeOrgRole or : orgRoles) {
            RoleModel r = realm.getRole(or.getRoleName());
            if (r != null) {
                allRoles.add(r);
                // Org role automatically grants application role in any client that defines this role
                for (ClientModel c : realm.getClientsStream().toList()) {
                    RoleModel cr = c.getRole(or.getRoleName());
                    if (cr != null) {
                        allRoles.add(cr);
                    }
                }
            }
        }

        // 2. Layer 1: Application Roles (Client Roles)
        List<ArdeAppRole> appRoles = db.getApplicationRoles(user.getEmpNumber());
        for (ArdeAppRole ar : appRoles) {
            String appName = ar.getApplicationName();
            for (ClientModel c : realm.getClientsStream().toList()) {
                String clientId = c.getClientId();
                String clientName = c.getName();
                boolean matches = (clientId != null && clientId.equalsIgnoreCase(appName))
                        || (clientId != null && clientId.replace("-", " ").equalsIgnoreCase(appName))
                        || (clientName != null && clientName.equalsIgnoreCase(appName));
                if (matches) {
                    RoleModel r = c.getRole(ar.getRoleName());
                    if (r != null) {
                        allRoles.add(r);
                    }
                }
            }
        }

        return Stream.concat(defaultRoles, allRoles.stream()).distinct();
    }

    @Override
    public Stream<RoleModel> getRealmRoleMappingsStream() {
        return getRoleMappingsStream().filter(r -> !r.isClientRole());
    }

    @Override
    public Stream<RoleModel> getClientRoleMappingsStream(ClientModel client) {
        return getRoleMappingsStream().filter(r -> r.isClientRole() && client.equals(r.getContainer()));
    }

    @Override
    public boolean hasRole(RoleModel role) {
        return getRoleMappingsStream().anyMatch(r -> r.getId().equals(role.getId()));
    }

    @Override
    public void grantRole(RoleModel role) {
        if (role == null || db == null) {
            super.grantRole(role);
            return;
        }
        if (role.isClientRole() && role.getContainer() instanceof ClientModel) {
            ClientModel client = (ClientModel) role.getContainer();
            String clientId = client.getClientId();
            String clientName = client.getName();
            String roleName = role.getName();
            boolean ok = db.assignAppRole(user.getEmpNumber(), clientId, clientName, roleName);
            if (ok) {
                logger.infof("User %d successfully assigned client role %s in client %s", user.getEmpNumber(), roleName, clientId);
            }
        } else if (!role.isClientRole()) {
            String roleName = role.getName();
            boolean ok = db.assignOrgRole(user.getEmpNumber(), roleName);
            if (ok) {
                logger.infof("User %d successfully assigned realm/org role %s", user.getEmpNumber(), roleName);
            }
        }
        super.grantRole(role);
    }

    @Override
    public void deleteRoleMapping(RoleModel role) {
        if (role == null || db == null) {
            super.deleteRoleMapping(role);
            return;
        }
        if (role.isClientRole() && role.getContainer() instanceof ClientModel) {
            ClientModel client = (ClientModel) role.getContainer();
            String clientId = client.getClientId();
            String clientName = client.getName();
            String roleName = role.getName();
            boolean ok = db.revokeAppRole(user.getEmpNumber(), clientId, clientName, roleName);
            if (ok) {
                logger.infof("User %d successfully revoked client role %s in client %s", user.getEmpNumber(), roleName, clientId);
            }
        } else if (!role.isClientRole()) {
            String roleName = role.getName();
            boolean ok = db.revokeOrgRole(user.getEmpNumber(), roleName);
            if (ok) {
                logger.infof("User %d successfully revoked realm/org role %s", user.getEmpNumber(), roleName);
            }
        }
        super.deleteRoleMapping(role);
    }

    @Override
    public void joinGroup(GroupModel group) {
        if (group == null || db == null) {
            return;
        }
        int groupCode = resolveGroupCode(group);
        if (groupCode > 0) {
            boolean ok = db.assignGroup(user.getEmpNumber(), groupCode);
            if (ok) {
                logger.infof("User %d successfully joined group %s (code: %d)", user.getEmpNumber(), group.getName(), groupCode);
            }
        }
    }

    @Override
    public void leaveGroup(GroupModel group) {
        if (group == null || db == null) {
            return;
        }
        int groupCode = resolveGroupCode(group);
        if (groupCode > 0) {
            boolean ok = db.revokeGroup(user.getEmpNumber(), groupCode);
            if (ok) {
                logger.infof("User %d successfully left group %s (code: %d)", user.getEmpNumber(), group.getName(), groupCode);
            }
        }
    }

    @Override
    public Stream<GroupModel> getGroupsStream() {
        Stream<GroupModel> defaultGroups = super.getGroupsStream();
        if (db == null) {
            return defaultGroups;
        }

        db.cleanupOrphanedGroups(ArdeUserStorageProvider.getActiveKeycloakGroupCodes(realm));

        List<ArdeGroupRole> groupRoles = db.getGroupRoles(user.getEmpNumber());
        List<GroupModel> groups = new ArrayList<>();
        List<GroupModel> realmGroups = realm.getGroupsStream().toList();

        for (ArdeGroupRole gr : groupRoles) {
            int code = gr.getGroupCode();
            String codeStr = String.valueOf(code);
            String groupName = gr.getGroupName();

            for (GroupModel gm : realmGroups) {
                String gmCode = gm.getFirstAttribute("group_code");
                if (codeStr.equals(gmCode)) {
                    groups.add(gm);
                    break;
                }
                if (gm.getName().equalsIgnoreCase(groupName)) {
                    groups.add(gm);
                    break;
                }
                if ((code == 101 && "Security".equalsIgnoreCase(gm.getName())) ||
                    (code == 102 && "Networking".equalsIgnoreCase(gm.getName())) ||
                    (code == 103 && "Applications".equalsIgnoreCase(gm.getName())) ||
                    (code == 104 && "Audit".equalsIgnoreCase(gm.getName()))) {
                    groups.add(gm);
                    break;
                }
            }
        }
        return Stream.concat(defaultGroups, groups.stream()).distinct();
    }

    @Override
    public boolean isMemberOf(GroupModel group) {
        if (group == null) {
            return false;
        }
        return getGroupsStream().anyMatch(g -> g.getId().equals(group.getId()));
    }

    private int resolveGroupCode(GroupModel group) {
        if (group == null) {
            return -1;
        }
        String codeAttr = group.getFirstAttribute("group_code");
        if (codeAttr != null && !codeAttr.isBlank()) {
            try {
                return Integer.parseInt(codeAttr.trim());
            } catch (NumberFormatException ignored) {}
        }

        String name = group.getName();
        if ("Security".equalsIgnoreCase(name)) return 101;
        if ("Networking".equalsIgnoreCase(name)) return 102;
        if ("Applications".equalsIgnoreCase(name)) return 103;
        if ("Audit".equalsIgnoreCase(name)) return 104;

        if (name != null && (name.startsWith("Group_") || name.startsWith("group_"))) {
            try {
                return Integer.parseInt(name.substring(6).trim());
            } catch (NumberFormatException ignored) {}
        }

        if (db != null) {
            int allocatedCode = db.findOrCreateGroupCode(name);
            if (allocatedCode > 0) {
                try {
                    group.setSingleAttribute("group_code", String.valueOf(allocatedCode));
                } catch (Exception ignored) {}
                return allocatedCode;
            }
        }
        return -1;
    }

    public ArdeUser getArdeUser() {
        return user;
    }
}
