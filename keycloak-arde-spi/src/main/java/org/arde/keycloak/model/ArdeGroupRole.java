package org.arde.keycloak.model;

/**
 * Model representing Layer 3 Group Role (useringrouproles -> grouproles -> roles).
 */
public class ArdeGroupRole {
    private int groupCode;
    private int roleId;
    private String roleName;

    public ArdeGroupRole() {}

    public ArdeGroupRole(int groupCode, int roleId, String roleName) {
        this.groupCode = groupCode;
        this.roleId = roleId;
        this.roleName = roleName;
    }

    public int getGroupCode() {
        return groupCode;
    }

    public void setGroupCode(int groupCode) {
        this.groupCode = groupCode;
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

    public String getGroupName() {
        switch (groupCode) {
            case 101: return "Security";
            case 102: return "Networking";
            case 103: return "Applications";
            case 104: return "Audit";
            default: return "Group_" + groupCode;
        }
    }

    @Override
    public String toString() {
        return roleName + "." + getGroupName();
    }
}
