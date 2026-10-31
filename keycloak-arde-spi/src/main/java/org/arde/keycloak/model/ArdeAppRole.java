package org.arde.keycloak.model;

/**
 * Model representing Layer 1 Application Role (userinroles -> applicationroles -> roles -> applications).
 */
public class ArdeAppRole {
    private int roleId;
    private String roleName;
    private int appId;
    private String applicationName;
    private String displayName;

    public ArdeAppRole() {}

    public ArdeAppRole(int roleId, String roleName, int appId, String applicationName, String displayName) {
        this.roleId = roleId;
        this.roleName = roleName;
        this.appId = appId;
        this.applicationName = applicationName;
        this.displayName = displayName;
    }

    public int getRoleId() {
        return roleId;
    }

    public void setRoleId(int roleId) {
        this.roleId = roleId;
    }

    public String getRoleName() {
        return roleName;
    }

    public void setRoleName(String roleName) {
        this.roleName = roleName;
    }

    public int getAppId() {
        return appId;
    }

    public void setAppId(int appId) {
        this.appId = appId;
    }

    public String getApplicationName() {
        return applicationName;
    }

    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
    }

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    @Override
    public String toString() {
        return roleName + "." + applicationName;
    }
}
