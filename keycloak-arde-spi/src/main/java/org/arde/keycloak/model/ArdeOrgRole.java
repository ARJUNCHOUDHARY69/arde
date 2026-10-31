package org.arde.keycloak.model;

/**
 * Model representing Layer 2 Organization-wide Role (userin_org_roles -> roles).
 */
public class ArdeOrgRole {
    private int roleId;
    private String roleName;

    public ArdeOrgRole() {}

    public ArdeOrgRole(int roleId, String roleName) {
        this.roleId = roleId;
        this.roleName = roleName;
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

    @Override
    public String toString() {
        return roleName;
    }
}
