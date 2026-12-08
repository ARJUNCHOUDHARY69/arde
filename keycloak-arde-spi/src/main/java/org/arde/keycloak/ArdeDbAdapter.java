package org.arde.keycloak;

import org.arde.keycloak.model.*;
import org.jboss.logging.Logger;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * ArDeSecurity Database Adapter.
 *
 * Provides a high-performance, transactional JDBC interface to MySQL 'ardesecurity'.
 * Key features:
 *   - Zero schema alterations: Strictly preserves legacy table structures and constraints.
 *   - 3-Tier RBAC Data Layer:
 *       * Layer 1 (Application Roles): 'applicationroles', 'userinroles'
 *       * Layer 2 (Organizational Roles): 'roles', 'userin_org_roles'
 *       * Layer 3 (Group Roles): 'grouproles', 'useringrouproles'
 *   - Hard-Delete Revocation: Ensures strict compliance by executing SQL DELETE on role/group revocation.
 *   - Universal .env configuration support via ArdeEnvLoader with fallback defaults.
 */
public class ArdeDbAdapter implements AutoCloseable {

    private static final Logger logger = Logger.getLogger(ArdeDbAdapter.class);

    private final String jdbcUrl;
    private final String dbUser;
    private final String dbPassword;

    public ArdeDbAdapter() {
        this(
            ArdeEnvLoader.get("DB_JDBC_URL", "jdbc:mysql://localhost:3306/ardesecurity?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"),
            ArdeEnvLoader.get("DB_USER", "keycloak_ro"),
            ArdeEnvLoader.get("DB_PASSWORD", "Kc@ArDe2026!")
        );
    }

    public ArdeDbAdapter(String jdbcUrl, String dbUser, String dbPassword) {
        this.jdbcUrl = jdbcUrl;
        this.dbUser = dbUser;
        this.dbPassword = dbPassword;

        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            logger.error("MySQL JDBC driver not found", e);
        }
    }

    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection(jdbcUrl, dbUser, dbPassword);
    }

    // ─────────────────────────────────────────────────────────────
    // User Lookups
    // ─────────────────────────────────────────────────────────────

    public ArdeUser findUserByEmpNumber(int empNumber) {
        String sql = "SELECT EMPNUMBER, EMAIL, PASSWORD, IS_ACTIVE, IS_LOCKEDOUT, " +
                     "       DCODE, USERNAME, CREATIONDATE, LASTLOGINDATE, FAILEDPASSWORDATTEMPTCOUNT, " +
                     "       APPLICATIONNAME, COMMENTS, PASSWORDQUESTION, PASSWORDANSWER, IS_APPROVED " +
                     "FROM users WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return mapRowToUser(rs);
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding user by EMPNUMBER: %d", empNumber);
        }
        return null;
    }

    public ArdeUser findUserByEmail(String email) {
        String sql = "SELECT EMPNUMBER, EMAIL, PASSWORD, IS_ACTIVE, IS_LOCKEDOUT, " +
                     "       DCODE, USERNAME, CREATIONDATE, LASTLOGINDATE, FAILEDPASSWORDATTEMPTCOUNT, " +
                     "       APPLICATIONNAME, COMMENTS, PASSWORDQUESTION, PASSWORDANSWER, IS_APPROVED " +
                     "FROM users WHERE EMAIL = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, email);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return mapRowToUser(rs);
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding user by email: %s", email);
        }
        return null;
    }

    public ArdeUser findUserByUsername(String username) {
        String sql = "SELECT EMPNUMBER, EMAIL, PASSWORD, IS_ACTIVE, IS_LOCKEDOUT, " +
                     "       DCODE, USERNAME, CREATIONDATE, LASTLOGINDATE, FAILEDPASSWORDATTEMPTCOUNT, " +
                     "       APPLICATIONNAME, COMMENTS, PASSWORDQUESTION, PASSWORDANSWER, IS_APPROVED " +
                     "FROM users WHERE USERNAME = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return mapRowToUser(rs);
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding user by USERNAME: %s", username);
        }
        return null;
    }

    public String getPassword(int empNumber) {
        String sql = "SELECT PASSWORD FROM users WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("PASSWORD");
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error fetching password for EMPNUMBER: %d", empNumber);
        }
        return null;
    }

    // ─────────────────────────────────────────────────────────────
    // Layer 1: Application Roles (userinroles -> applicationroles -> roles -> applications)
    // ─────────────────────────────────────────────────────────────

    public List<ArdeAppRole> getApplicationRoles(int empNumber) {
        String sql = "SELECT u.EMPNUMBER, uir.APP_ROLE_ID, ar.ROLEID, r.ROLENAME, " +
                     "       a.APPID, a.APPLICATIONNAME, a.DISPLAYNAME " +
                     "FROM users u " +
                     "INNER JOIN userinroles uir ON u.EMPNUMBER = uir.EMPLOYEE_NUMBER " +
                     "INNER JOIN applicationroles ar ON uir.APP_ROLE_ID = ar.APP_ROLEID " +
                     "INNER JOIN roles r ON ar.ROLEID = r.ROLEID " +
                     "INNER JOIN applications a ON ar.APPID = a.APPID " +
                     "WHERE u.EMPNUMBER = ? " +
                     "  AND (uir.ACTIVE = 'Y' OR uir.ACTIVE = '1') " +
                     "  AND (uir.ACTIVE_FLAG = 1 OR uir.ACTIVE_FLAG IS NULL)";

        List<ArdeAppRole> roles = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    roles.add(new ArdeAppRole(
                            rs.getInt("ROLEID"),
                            rs.getString("ROLENAME"),
                            rs.getInt("APPID"),
                            rs.getString("APPLICATIONNAME"),
                            rs.getString("DISPLAYNAME")
                    ));
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error fetching application roles for EMPNUMBER: %d", empNumber);
        }
        return roles;
    }

    // ─────────────────────────────────────────────────────────────
    // Layer 2: Organization-Wide Roles (userin_org_roles -> roles)
    // ─────────────────────────────────────────────────────────────

    public List<ArdeOrgRole> getOrgRoles(int empNumber) {
        String sql = "SELECT u.EMPNUMBER, uor.ROLEID, r.ROLENAME " +
                     "FROM users u " +
                     "INNER JOIN userin_org_roles uor ON u.EMPNUMBER = uor.EMPLOYEE_NUMBER " +
                     "INNER JOIN roles r ON uor.ROLEID = r.ROLEID " +
                     "WHERE u.EMPNUMBER = ? " +
                     "  AND (uor.ACTIVE = 'Y' OR uor.ACTIVE = '1') " +
                     "  AND (uor.ACTIVE_FLAG = 1 OR uor.ACTIVE_FLAG IS NULL) " +
                     "ORDER BY u.EMPNUMBER";

        List<ArdeOrgRole> roles = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    roles.add(new ArdeOrgRole(
                            rs.getInt("ROLEID"),
                            rs.getString("ROLENAME")
                    ));
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error fetching org roles for EMPNUMBER: %d", empNumber);
        }
        return roles;
    }

    // ─────────────────────────────────────────────────────────────
    // Layer 3: Group Roles (useringrouproles -> grouproles -> roles)
    // ─────────────────────────────────────────────────────────────

    public List<ArdeGroupRole> getGroupRoles(int empNumber) {
        String sql = "SELECT u.EMPNUMBER, gr.GROUP_CODE, r.ROLEID, r.ROLENAME " +
                     "FROM users u " +
                     "INNER JOIN useringrouproles ugr ON u.EMPNUMBER = ugr.EMPLOYEE_NUMBER " +
                     "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                     "LEFT JOIN roles r ON gr.ROLE_ID = r.ROLEID " +
                     "WHERE u.EMPNUMBER = ? " +
                     "  AND (ugr.ACTIVE = 'Y' OR ugr.ACTIVE = '1' OR ugr.ACTIVE IS NULL) " +
                     "ORDER BY u.EMPNUMBER";

        List<ArdeGroupRole> roles = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    int roleId = rs.getInt("ROLEID");
                    String roleName = rs.getString("ROLENAME");
                    roles.add(new ArdeGroupRole(
                            rs.getInt("GROUP_CODE"),
                            roleId,
                            roleName != null ? roleName : ""
                    ));
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error fetching group roles for EMPNUMBER: %d", empNumber);
        }
        return roles;
    }

    // ─────────────────────────────────────────────────────────────
    // Role and Group Membership Queries (Users in Role / Group Members)
    // ─────────────────────────────────────────────────────────────

    public List<Integer> findEmpNumbersByRole(String roleName, String clientIdentifier, boolean isClientRole) {
        List<Integer> empNumbers = new ArrayList<>();
        String sql;
        if (isClientRole && clientIdentifier != null && !clientIdentifier.isBlank()) {
            sql = "SELECT DISTINCT u.EMPNUMBER " +
                  "FROM users u " +
                  "LEFT JOIN userinroles uir ON u.EMPNUMBER = uir.EMPLOYEE_NUMBER AND (uir.ACTIVE = 'Y' OR uir.ACTIVE = '1') " +
                  "LEFT JOIN applicationroles ar ON uir.APP_ROLE_ID = ar.APP_ROLEID " +
                  "LEFT JOIN roles r1 ON ar.ROLEID = r1.ROLEID " +
                  "LEFT JOIN applications a ON ar.APPID = a.APPID " +
                  "LEFT JOIN userin_org_roles uor ON u.EMPNUMBER = uor.EMPLOYEE_NUMBER AND (uor.ACTIVE = 'Y' OR uor.ACTIVE = '1') " +
                  "LEFT JOIN roles r2 ON uor.ROLEID = r2.ROLEID " +
                  "WHERE ( " +
                  "   (r1.ROLENAME = ? AND (a.APPLICATIONNAME = ? OR a.APPLICATIONNAME = ? OR a.DISPLAYNAME = ?)) " +
                  "   OR (r2.ROLENAME = ?) " +
                  ") " +
                  "ORDER BY u.EMPNUMBER";
            try (Connection conn = getConnection();
                 PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, roleName);
                ps.setString(2, clientIdentifier);
                ps.setString(3, clientIdentifier.replace("-", " "));
                ps.setString(4, clientIdentifier);
                ps.setString(5, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        empNumbers.add(rs.getInt("EMPNUMBER"));
                    }
                }
            } catch (SQLException e) {
                logger.errorf(e, "Error finding employees by client role: %s, client: %s", roleName, clientIdentifier);
            }
        } else {
            sql = "SELECT DISTINCT u.EMPNUMBER " +
                  "FROM users u " +
                  "LEFT JOIN userin_org_roles uor ON u.EMPNUMBER = uor.EMPLOYEE_NUMBER " +
                  "LEFT JOIN roles r1 ON uor.ROLEID = r1.ROLEID AND (uor.ACTIVE = 'Y' OR uor.ACTIVE = '1') " +
                  "LEFT JOIN useringrouproles ugr ON u.EMPNUMBER = ugr.EMPLOYEE_NUMBER " +
                  "LEFT JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                  "LEFT JOIN roles r2 ON gr.ROLE_ID = r2.ROLEID AND (ugr.ACTIVE = 'Y' OR ugr.ACTIVE = '1' OR ugr.ACTIVE IS NULL) " +
                  "WHERE (r1.ROLENAME = ? OR r2.ROLENAME = ?) " +
                  "ORDER BY u.EMPNUMBER";
            try (Connection conn = getConnection();
                 PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, roleName);
                ps.setString(2, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        empNumbers.add(rs.getInt("EMPNUMBER"));
                    }
                }
            } catch (SQLException e) {
                logger.errorf(e, "Error finding employees by realm role: %s", roleName);
            }
        }
        return empNumbers;
    }

    public List<Integer> findEmpNumbersByGroup(String groupName, String groupCode) {
        List<Integer> empNumbers = new ArrayList<>();
        String sql = "SELECT DISTINCT u.EMPNUMBER " +
                     "FROM users u " +
                     "INNER JOIN useringrouproles ugr ON u.EMPNUMBER = ugr.EMPLOYEE_NUMBER " +
                     "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                     "WHERE (ugr.ACTIVE = 'Y' OR ugr.ACTIVE = '1' OR ugr.ACTIVE IS NULL) " +
                     "  AND ( " +
                     "       (? IS NOT NULL AND gr.GROUP_CODE = ?) " +
                     "       OR (? = 'Security' AND gr.GROUP_CODE = 101) " +
                     "       OR (? = 'Networking' AND gr.GROUP_CODE = 102) " +
                     "       OR (? = 'Applications' AND gr.GROUP_CODE = 103) " +
                     "       OR (? = 'Audit' AND gr.GROUP_CODE = 104) " +
                     "  ) " +
                     "ORDER BY u.EMPNUMBER";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            int codeInt = -1;
            if (groupCode != null) {
                try {
                    codeInt = Integer.parseInt(groupCode);
                } catch (NumberFormatException ignored) {}
            }
            ps.setString(1, groupCode);
            ps.setInt(2, codeInt);
            ps.setString(3, groupName);
            ps.setString(4, groupName);
            ps.setString(5, groupName);
            ps.setString(6, groupName);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    empNumbers.add(rs.getInt("EMPNUMBER"));
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding employees by group: %s (%s)", groupName, groupCode);
        }
        return empNumbers;
    }

    // ─────────────────────────────────────────────────────────────
    // Phase 2: Two-Way Group Management Writes (assignGroup, revokeGroup)
    // ─────────────────────────────────────────────────────────────

    public boolean assignGroup(int empNumber, int groupCode) {
        String checkSql = "SELECT ugr.GROUPROLE_ID, ugr.ACTIVE " +
                          "FROM useringrouproles ugr " +
                          "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                          "WHERE ugr.EMPLOYEE_NUMBER = ? AND gr.GROUP_CODE = ? " +
                          "LIMIT 1";

        String updateSql = "UPDATE useringrouproles ugr " +
                           "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                           "SET ugr.ACTIVE = 'Y', ugr.FROMDATE = NOW(), ugr.TODATE = NULL " +
                           "WHERE ugr.EMPLOYEE_NUMBER = ? AND gr.GROUP_CODE = ?";

        String findRoleIdSql = "SELECT GROUPROLEID FROM grouproles WHERE GROUP_CODE = ? ORDER BY GROUPROLEID ASC LIMIT 1";

        String insertGrSql = "INSERT INTO grouproles (GROUP_CODE, ROLE_ID) VALUES (?, NULL)";

        String insertUgrSql = "INSERT INTO useringrouproles (GROUPROLE_ID, EMPLOYEE_NUMBER, FROMDATE, ACTIVE, TODATE) " +
                              "VALUES (?, ?, NOW(), 'Y', NULL)";

        try (Connection conn = getConnection()) {
            boolean rowExists = false;
            boolean isActive = false;
            try (PreparedStatement ps = conn.prepareStatement(checkSql)) {
                ps.setInt(1, empNumber);
                ps.setInt(2, groupCode);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        rowExists = true;
                        String active = rs.getString("ACTIVE");
                        isActive = "Y".equalsIgnoreCase(active) || "1".equals(active);
                    }
                }
            }

            if (rowExists) {
                if (isActive) {
                    return true;
                }
                try (PreparedStatement ps = conn.prepareStatement(updateSql)) {
                    ps.setInt(1, empNumber);
                    ps.setInt(2, groupCode);
                    return ps.executeUpdate() > 0;
                }
            }

            int groupRoleId = -1;
            try (PreparedStatement ps = conn.prepareStatement(findRoleIdSql)) {
                ps.setInt(1, groupCode);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        groupRoleId = rs.getInt("GROUPROLEID");
                    }
                }
            }

            if (groupRoleId <= 0) {
                try (PreparedStatement ps = conn.prepareStatement(insertGrSql, Statement.RETURN_GENERATED_KEYS)) {
                    ps.setInt(1, groupCode);
                    ps.executeUpdate();
                    try (ResultSet rs = ps.getGeneratedKeys()) {
                        if (rs.next()) {
                            groupRoleId = rs.getInt(1);
                        }
                    }
                }
            }

            if (groupRoleId <= 0) {
                logger.errorf("Could not find or create GROUPROLEID for groupCode %d", groupCode);
                return false;
            }

            try (PreparedStatement ps = conn.prepareStatement(insertUgrSql)) {
                ps.setInt(1, groupRoleId);
                ps.setInt(2, empNumber);
                return ps.executeUpdate() > 0;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error assigning group %d to EMPNUMBER %d", groupCode, empNumber);
            return false;
        }
    }

    public boolean revokeGroup(int empNumber, int groupCode) {
        String sql = "DELETE ugr FROM useringrouproles ugr " +
                     "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                     "WHERE ugr.EMPLOYEE_NUMBER = ? AND gr.GROUP_CODE = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            ps.setInt(2, groupCode);
            int deleted = ps.executeUpdate();
            return deleted > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error hard-deleting group %d membership for EMPNUMBER %d", groupCode, empNumber);
            return false;
        }
    }

    public boolean deleteGroup(int groupCode) {
        String delUgr = "DELETE ugr FROM useringrouproles ugr " +
                        "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                        "WHERE gr.GROUP_CODE = ?";
        String delGr = "DELETE FROM grouproles WHERE GROUP_CODE = ?";
        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps = conn.prepareStatement(delUgr)) {
                    ps.setInt(1, groupCode);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delGr)) {
                    ps.setInt(1, groupCode);
                    ps.executeUpdate();
                }
                conn.commit();
                return true;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error hard-deleting group entity for groupCode %d", groupCode);
            return false;
        }
    }

    public void cleanupOrphanedGroups(Set<Integer> activeGroupCodes) {
        String findOrphansSql = "SELECT DISTINCT GROUP_CODE FROM grouproles WHERE GROUP_CODE > 104";
        String delUgr = "DELETE ugr FROM useringrouproles ugr " +
                        "INNER JOIN grouproles gr ON ugr.GROUPROLE_ID = gr.GROUPROLEID " +
                        "WHERE gr.GROUP_CODE = ?";
        String delGr = "DELETE FROM grouproles WHERE GROUP_CODE = ?";

        try (Connection conn = getConnection()) {
            List<Integer> orphanedCodes = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(findOrphansSql);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    int code = rs.getInt("GROUP_CODE");
                    if (!activeGroupCodes.contains(code)) {
                        orphanedCodes.add(code);
                    }
                }
            }

            if (!orphanedCodes.isEmpty()) {
                conn.setAutoCommit(false);
                try {
                    for (int orphanCode : orphanedCodes) {
                        try (PreparedStatement ps = conn.prepareStatement(delUgr)) {
                            ps.setInt(1, orphanCode);
                            ps.executeUpdate();
                        }
                        try (PreparedStatement ps = conn.prepareStatement(delGr)) {
                            ps.setInt(1, orphanCode);
                            ps.executeUpdate();
                        }
                        logger.infof("Cleaned up orphaned group %d and its memberships from MySQL", orphanCode);
                    }
                    conn.commit();
                } catch (SQLException e) {
                    conn.rollback();
                    throw e;
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error cleaning up orphaned groups from MySQL");
        }
    }

    public void cleanupOrphanedApplications(Set<String> activeClientNames) {
        String findOrphans = "SELECT APPID, APPLICATIONNAME, DISPLAYNAME FROM applications WHERE APPID > 5";
        String delUir = "DELETE uir FROM userinroles uir INNER JOIN applicationroles ar ON uir.APP_ROLE_ID = ar.APP_ROLEID WHERE ar.APPID = ?";
        String delAr = "DELETE FROM applicationroles WHERE APPID = ?";
        String delApp = "DELETE FROM applications WHERE APPID = ?";

        try (Connection conn = getConnection()) {
            List<Integer> orphanAppIds = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(findOrphans);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    int appId = rs.getInt("APPID");
                    String appName = rs.getString("APPLICATIONNAME");
                    String dispName = rs.getString("DISPLAYNAME");
                    boolean matches = false;
                    for (String active : activeClientNames) {
                        if (active.equalsIgnoreCase(appName) 
                                || active.replace("-", " ").equalsIgnoreCase(appName)
                                || (dispName != null && active.equalsIgnoreCase(dispName))) {
                            matches = true;
                            break;
                        }
                    }
                    if (!matches) {
                        orphanAppIds.add(appId);
                    }
                }
            }

            if (!orphanAppIds.isEmpty()) {
                conn.setAutoCommit(false);
                try {
                    for (int appId : orphanAppIds) {
                        try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                            ps.setInt(1, appId);
                            ps.executeUpdate();
                        }
                        try (PreparedStatement ps = conn.prepareStatement(delAr)) {
                            ps.setInt(1, appId);
                            ps.executeUpdate();
                        }
                        try (PreparedStatement ps = conn.prepareStatement(delApp)) {
                            ps.setInt(1, appId);
                            ps.executeUpdate();
                        }
                        logger.infof("Cleaned up orphaned application APPID %d from MySQL", appId);
                    }
                    conn.commit();
                } catch (SQLException e) {
                    conn.rollback();
                    throw e;
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error cleaning up orphaned applications from MySQL");
        }
    }

    public void cleanupOrphanedAppRoles(int appId, Set<String> activeRoleNames) {
        String findRoles = "SELECT ar.APP_ROLEID, r.ROLENAME FROM applicationroles ar " +
                           "INNER JOIN roles r ON ar.ROLEID = r.ROLEID " +
                           "WHERE ar.APPID = ? AND ar.APP_ROLEID > 12";
        String delUir = "DELETE FROM userinroles WHERE APP_ROLE_ID = ?";
        String delAr = "DELETE FROM applicationroles WHERE APP_ROLEID = ?";

        try (Connection conn = getConnection()) {
            List<Integer> orphanRoleIds = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(findRoles)) {
                ps.setInt(1, appId);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        int appRoleId = rs.getInt("APP_ROLEID");
                        String roleName = rs.getString("ROLENAME");
                        if (!activeRoleNames.contains(roleName)) {
                            orphanRoleIds.add(appRoleId);
                        }
                    }
                }
            }

            if (!orphanRoleIds.isEmpty()) {
                conn.setAutoCommit(false);
                try {
                    for (int appRoleId : orphanRoleIds) {
                        try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                            ps.setInt(1, appRoleId);
                            ps.executeUpdate();
                        }
                        try (PreparedStatement ps = conn.prepareStatement(delAr)) {
                            ps.setInt(1, appRoleId);
                            ps.executeUpdate();
                        }
                        logger.infof("Cleaned up orphaned application role APP_ROLEID %d from MySQL", appRoleId);
                    }
                    conn.commit();
                } catch (SQLException e) {
                    conn.rollback();
                    throw e;
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error cleaning up orphaned application roles for APPID %d", appId);
        }
    }

    public int findOrCreateGroupCode(String groupName) {
        if ("Security".equalsIgnoreCase(groupName)) return 101;
        if ("Networking".equalsIgnoreCase(groupName)) return 102;
        if ("Applications".equalsIgnoreCase(groupName)) return 103;
        if ("Audit".equalsIgnoreCase(groupName)) return 104;

        if (groupName != null && (groupName.startsWith("Group_") || groupName.startsWith("group_"))) {
            try {
                return Integer.parseInt(groupName.substring(6).trim());
            } catch (NumberFormatException ignored) {}
        }

        String nextCodeSql = "SELECT COALESCE(MAX(GROUP_CODE), 104) + 1 AS NEXT_CODE FROM grouproles";
        String insertSql = "INSERT INTO grouproles (GROUP_CODE, ROLE_ID) VALUES (?, NULL)";

        try (Connection conn = getConnection()) {
            int nextCode = 105;
            try (PreparedStatement ps = conn.prepareStatement(nextCodeSql);
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    nextCode = rs.getInt("NEXT_CODE");
                }
            }
            try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                ps.setInt(1, nextCode);
                ps.executeUpdate();
            }
            return nextCode;
        } catch (SQLException e) {
            logger.errorf(e, "Error finding or creating group code for %s", groupName);
            return -1;
        }
    }

    // ─────────────────────────────────────────────────────────────
    // Phase 2 (Part B): Two-Way Application, Client Role, and Org Role Writes
    // ─────────────────────────────────────────────────────────────

    public int findOrCreateApplication(String clientId, String clientName) {
        String query = "SELECT APPID FROM applications " +
                       "WHERE APPLICATIONNAME = ? " +
                       "   OR APPLICATIONNAME = ? " +
                       "   OR APPLICATIONNAME = ? " +
                       "   OR DISPLAYNAME = ? " +
                       "   OR DISPLAYNAME = ? " +
                       "ORDER BY APPID ASC LIMIT 1";
        try (Connection conn = getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(query)) {
                ps.setString(1, clientName != null ? clientName : clientId);
                ps.setString(2, clientId);
                ps.setString(3, clientId != null ? clientId.replace("-", " ") : "");
                ps.setString(4, clientName != null ? clientName : clientId);
                ps.setString(5, clientId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return rs.getInt("APPID");
                    }
                }
            }

            // Not found, insert new application
            String insert = "INSERT INTO applications (APPLICATIONNAME, DISPLAYNAME, `SHOW`, SHOW_FLAG) VALUES (?, ?, 'Y', 1)";
            try (PreparedStatement ps = conn.prepareStatement(insert, Statement.RETURN_GENERATED_KEYS)) {
                String appName = (clientName != null && !clientName.isBlank()) ? clientName : clientId;
                ps.setString(1, appName);
                ps.setString(2, appName);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (rs.next()) {
                        return rs.getInt(1);
                    }
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding or creating application for clientId: %s, clientName: %s", clientId, clientName);
        }
        return -1;
    }

    public int findOrCreateRole(String roleName, int roleType) {
        String query = "SELECT ROLEID FROM roles WHERE ROLENAME = ? LIMIT 1";
        String insert = "INSERT INTO roles (ROLENAME, ROLEDESCRIPTION, ROLETYPE) VALUES (?, ?, ?)";
        try (Connection conn = getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(query)) {
                ps.setString(1, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return rs.getInt("ROLEID");
                    }
                }
            }
            try (PreparedStatement ps = conn.prepareStatement(insert, Statement.RETURN_GENERATED_KEYS)) {
                ps.setString(1, roleName);
                ps.setString(2, roleName);
                ps.setInt(3, roleType);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (rs.next()) {
                        return rs.getInt(1);
                    }
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding or creating role for roleName: %s", roleName);
        }
        return -1;
    }

    public int findOrCreateAppRoleId(int appId, int roleId) {
        String query = "SELECT APP_ROLEID FROM applicationroles WHERE APPID = ? AND ROLEID = ? LIMIT 1";
        String insert = "INSERT INTO applicationroles (APPID, ROLEID) VALUES (?, ?)";
        try (Connection conn = getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(query)) {
                ps.setInt(1, appId);
                ps.setInt(2, roleId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return rs.getInt("APP_ROLEID");
                    }
                }
            }
            try (PreparedStatement ps = conn.prepareStatement(insert, Statement.RETURN_GENERATED_KEYS)) {
                ps.setInt(1, appId);
                ps.setInt(2, roleId);
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (rs.next()) {
                        return rs.getInt(1);
                    }
                }
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error finding or creating applicationroles for appId: %d, roleId: %d", appId, roleId);
        }
        return -1;
    }

    public boolean assignAppRole(int empNumber, String clientId, String clientName, String roleName) {
        int appId = findOrCreateApplication(clientId, clientName);
        if (appId <= 0) {
            logger.errorf("Could not find or create APPID for clientId: %s", clientId);
            return false;
        }

        int roleId = findOrCreateRole(roleName, 2);
        if (roleId <= 0) {
            logger.errorf("Could not find or create ROLEID for roleName: %s", roleName);
            return false;
        }

        int appRoleId = findOrCreateAppRoleId(appId, roleId);
        if (appRoleId <= 0) {
            logger.errorf("Could not find or create APP_ROLEID for appId: %d, roleId: %d", appId, roleId);
            return false;
        }

        String checkSql = "SELECT ACTIVE FROM userinroles WHERE EMPLOYEE_NUMBER = ? AND APP_ROLE_ID = ? LIMIT 1";
        String updateSql = "UPDATE userinroles SET ACTIVE = 'Y', ACTIVE_FLAG = 1, FROMDATE = NOW(), TODATE = NULL WHERE EMPLOYEE_NUMBER = ? AND APP_ROLE_ID = ?";
        String insertSql = "INSERT INTO userinroles (EMPLOYEE_NUMBER, APP_ROLE_ID, FROMDATE, ACTIVE, ACTIVE_FLAG, TODATE) VALUES (?, ?, NOW(), 'Y', 1, NULL)";

        try (Connection conn = getConnection()) {
            boolean exists = false;
            boolean active = false;
            try (PreparedStatement ps = conn.prepareStatement(checkSql)) {
                ps.setInt(1, empNumber);
                ps.setInt(2, appRoleId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        exists = true;
                        String act = rs.getString("ACTIVE");
                        active = "Y".equalsIgnoreCase(act) || "1".equals(act);
                    }
                }
            }

            if (exists) {
                if (active) {
                    return true;
                }
                try (PreparedStatement ps = conn.prepareStatement(updateSql)) {
                    ps.setInt(1, empNumber);
                    ps.setInt(2, appRoleId);
                    return ps.executeUpdate() > 0;
                }
            }

            try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                ps.setInt(1, empNumber);
                ps.setInt(2, appRoleId);
                return ps.executeUpdate() > 0;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error assigning app role (appRoleId: %d) to EMPNUMBER %d", appRoleId, empNumber);
            return false;
        }
    }

    public boolean revokeAppRole(int empNumber, String clientId, String clientName, String roleName) {
        String findAppRoleIds = "SELECT ar.APP_ROLEID FROM applicationroles ar " +
                                "INNER JOIN applications a ON ar.APPID = a.APPID " +
                                "INNER JOIN roles r ON ar.ROLEID = r.ROLEID " +
                                "WHERE (a.APPLICATIONNAME = ? OR a.APPLICATIONNAME = ? OR a.APPLICATIONNAME = ? OR a.DISPLAYNAME = ? OR a.DISPLAYNAME = ?) " +
                                "  AND r.ROLENAME = ?";

        String deleteUir = "DELETE FROM userinroles WHERE EMPLOYEE_NUMBER = ? AND APP_ROLE_ID = ?";

        try (Connection conn = getConnection()) {
            List<Integer> appRoleIds = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(findAppRoleIds)) {
                ps.setString(1, clientName != null ? clientName : clientId);
                ps.setString(2, clientId);
                ps.setString(3, clientId != null ? clientId.replace("-", " ") : "");
                ps.setString(4, clientName != null ? clientName : clientId);
                ps.setString(5, clientId);
                ps.setString(6, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        appRoleIds.add(rs.getInt("APP_ROLEID"));
                    }
                }
            }

            int deletedTotal = 0;
            for (int appRoleId : appRoleIds) {
                try (PreparedStatement ps = conn.prepareStatement(deleteUir)) {
                    ps.setInt(1, empNumber);
                    ps.setInt(2, appRoleId);
                    deletedTotal += ps.executeUpdate();
                }
            }
            return deletedTotal > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error revoking app role %s in client %s for EMPNUMBER %d", roleName, clientId, empNumber);
            return false;
        }
    }

    public boolean assignOrgRole(int empNumber, String roleName) {
        if (roleName == null || roleName.isBlank()) {
            return false;
        }
        if ("offline_access".equalsIgnoreCase(roleName) ||
            "uma_authorization".equalsIgnoreCase(roleName) ||
            roleName.toLowerCase().startsWith("default-roles-")) {
            return true;
        }

        int roleId = findOrCreateRole(roleName, 1);
        if (roleId <= 0) {
            return false;
        }

        String checkSql = "SELECT ACTIVE FROM userin_org_roles WHERE EMPLOYEE_NUMBER = ? AND ROLEID = ? LIMIT 1";
        String updateSql = "UPDATE userin_org_roles SET ACTIVE = 'Y', ACTIVE_FLAG = 1, FROMDATE = NOW(), TODATE = NULL WHERE EMPLOYEE_NUMBER = ? AND ROLEID = ?";
        String insertSql = "INSERT INTO userin_org_roles (EMPLOYEE_NUMBER, ROLEID, FROMDATE, ACTIVE, ACTIVE_FLAG, TODATE) VALUES (?, ?, NOW(), 'Y', 1, NULL)";

        try (Connection conn = getConnection()) {
            boolean exists = false;
            boolean active = false;
            try (PreparedStatement ps = conn.prepareStatement(checkSql)) {
                ps.setInt(1, empNumber);
                ps.setInt(2, roleId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        exists = true;
                        String act = rs.getString("ACTIVE");
                        active = "Y".equalsIgnoreCase(act) || "1".equals(act);
                    }
                }
            }

            if (exists) {
                if (active) return true;
                try (PreparedStatement ps = conn.prepareStatement(updateSql)) {
                    ps.setInt(1, empNumber);
                    ps.setInt(2, roleId);
                    return ps.executeUpdate() > 0;
                }
            }

            try (PreparedStatement ps = conn.prepareStatement(insertSql)) {
                ps.setInt(1, empNumber);
                ps.setInt(2, roleId);
                return ps.executeUpdate() > 0;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error assigning org role %s to EMPNUMBER %d", roleName, empNumber);
            return false;
        }
    }

    public boolean revokeOrgRole(int empNumber, String roleName) {
        if (roleName == null || roleName.isBlank()) {
            return false;
        }
        if ("offline_access".equalsIgnoreCase(roleName) ||
            "uma_authorization".equalsIgnoreCase(roleName) ||
            roleName.toLowerCase().startsWith("default-roles-")) {
            return true;
        }

        String sql = "DELETE uor FROM userin_org_roles uor " +
                     "INNER JOIN roles r ON uor.ROLEID = r.ROLEID " +
                     "WHERE uor.EMPLOYEE_NUMBER = ? AND r.ROLENAME = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            ps.setString(2, roleName);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error revoking org role %s for EMPNUMBER %d", roleName, empNumber);
            return false;
        }
    }

    public boolean deleteApplication(String clientIdentifier) {
        String findAppId = "SELECT APPID FROM applications " +
                           "WHERE APPLICATIONNAME = ? OR APPLICATIONNAME = ? OR DISPLAYNAME = ? LIMIT 1";
        String delUir = "DELETE uir FROM userinroles uir " +
                        "INNER JOIN applicationroles ar ON uir.APP_ROLE_ID = ar.APP_ROLEID " +
                        "WHERE ar.APPID = ?";
        String delAr = "DELETE FROM applicationroles WHERE APPID = ?";
        String delApp = "DELETE FROM applications WHERE APPID = ?";

        try (Connection conn = getConnection()) {
            int appId = -1;
            try (PreparedStatement ps = conn.prepareStatement(findAppId)) {
                ps.setString(1, clientIdentifier);
                ps.setString(2, clientIdentifier.replace("-", " "));
                ps.setString(3, clientIdentifier);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        appId = rs.getInt("APPID");
                    }
                }
            }

            if (appId <= 0) {
                return false;
            }

            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                    ps.setInt(1, appId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delAr)) {
                    ps.setInt(1, appId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delApp)) {
                    ps.setInt(1, appId);
                    ps.executeUpdate();
                }
                conn.commit();
                return true;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error hard-deleting application: %s", clientIdentifier);
            return false;
        }
    }

    public boolean deleteAppRole(String clientIdentifier, String roleName) {
        String findAppRoleId = "SELECT ar.APP_ROLEID FROM applicationroles ar " +
                               "INNER JOIN applications a ON ar.APPID = a.APPID " +
                               "INNER JOIN roles r ON ar.ROLEID = r.ROLEID " +
                               "WHERE (a.APPLICATIONNAME = ? OR a.APPLICATIONNAME = ? OR a.DISPLAYNAME = ?) " +
                               "  AND r.ROLENAME = ? LIMIT 1";
        String delUir = "DELETE FROM userinroles WHERE APP_ROLE_ID = ?";
        String delAr = "DELETE FROM applicationroles WHERE APP_ROLEID = ?";

        try (Connection conn = getConnection()) {
            int appRoleId = -1;
            try (PreparedStatement ps = conn.prepareStatement(findAppRoleId)) {
                ps.setString(1, clientIdentifier);
                ps.setString(2, clientIdentifier.replace("-", " "));
                ps.setString(3, clientIdentifier);
                ps.setString(4, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        appRoleId = rs.getInt("APP_ROLEID");
                    }
                }
            }

            if (appRoleId <= 0) {
                return false;
            }

            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                    ps.setInt(1, appRoleId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delAr)) {
                    ps.setInt(1, appRoleId);
                    ps.executeUpdate();
                }
                conn.commit();
                return true;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error deleting app role %s from client %s", roleName, clientIdentifier);
            return false;
        }
    }

    public boolean deleteRealmRole(String roleName) {
        if (roleName == null || roleName.isBlank()) {
            return false;
        }
        // Protect seed roles and system roles from deletion
        Set<String> protectedRoles = Set.of(
            "security administrator", "security auditor", "asset manager",
            "network administrator", "security analyst", "application user",
            "offline_access", "uma_authorization"
        );
        if (protectedRoles.contains(roleName.trim().toLowerCase()) || roleName.toLowerCase().startsWith("default-roles-")) {
            logger.warnf("Attempted to delete protected realm role: %s. Aborted.", roleName);
            return false;
        }

        String findRole = "SELECT ROLEID FROM roles WHERE ROLENAME = ? AND ROLEID > 6";
        String delUor = "DELETE FROM userin_org_roles WHERE ROLEID = ?";
        String delUir = "DELETE uir FROM userinroles uir INNER JOIN applicationroles ar ON uir.APP_ROLE_ID = ar.APP_ROLEID WHERE ar.ROLEID = ?";
        String delAr = "DELETE FROM applicationroles WHERE ROLEID = ?";
        String delGr = "DELETE FROM grouproles WHERE ROLE_ID = ?";
        String delRole = "DELETE FROM roles WHERE ROLEID = ? AND ROLEID > 6";

        try (Connection conn = getConnection()) {
            int roleId = -1;
            try (PreparedStatement ps = conn.prepareStatement(findRole)) {
                ps.setString(1, roleName);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        roleId = rs.getInt("ROLEID");
                    }
                }
            }

            if (roleId <= 6) {
                return false;
            }

            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps = conn.prepareStatement(delUor)) {
                    ps.setInt(1, roleId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                    ps.setInt(1, roleId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delAr)) {
                    ps.setInt(1, roleId);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delGr)) {
                    ps.setInt(1, roleId);
                    ps.executeUpdate();
                }
                int deleted;
                try (PreparedStatement ps = conn.prepareStatement(delRole)) {
                    ps.setInt(1, roleId);
                    deleted = ps.executeUpdate();
                }
                conn.commit();
                logger.infof("Successfully deleted dynamic realm role %s (ROLEID: %d) from MySQL", roleName, roleId);
                return deleted > 0;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error deleting dynamic realm role %s from MySQL", roleName);
            return false;
        }
    }

    // ─────────────────────────────────────────────────────────────
    // Pagination and Counts (Keycloak Admin Console support)
    // ─────────────────────────────────────────────────────────────

    public List<ArdeUser> listUsers(int firstResult, int maxResults) {
        String sql = "SELECT EMPNUMBER, EMAIL, PASSWORD, IS_ACTIVE, IS_LOCKEDOUT, " +
                     "       DCODE, USERNAME, CREATIONDATE, LASTLOGINDATE, FAILEDPASSWORDATTEMPTCOUNT, " +
                     "       APPLICATIONNAME, COMMENTS, PASSWORDQUESTION, PASSWORDANSWER, IS_APPROVED " +
                     "FROM users " +
                     "ORDER BY EMPNUMBER " +
                     "LIMIT ? OFFSET ?";

        List<ArdeUser> users = new ArrayList<>();
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, maxResults);
            ps.setInt(2, firstResult);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    users.add(mapRowToUser(rs));
                }
            }
        } catch (SQLException e) {
            logger.error("Error listing users from database", e);
        }
        return users;
    }

    public int countUsers() {
        String sql = "SELECT COUNT(*) FROM users";
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        } catch (SQLException e) {
            logger.error("Error counting users from database", e);
        }
        return 0;
    }

    // ─────────────────────────────────────────────────────────────
    // User CRUD (Phase 1: Two-Way Sync)
    // ─────────────────────────────────────────────────────────────

    public int getNextEmpNumber() {
        String sql = "SELECT COALESCE(MAX(EMPNUMBER), 1000) + 1 FROM users";
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        } catch (SQLException e) {
            logger.error("Error getting next EMPNUMBER from database", e);
        }
        return 1009;
    }

    public boolean createUser(int empNumber, String username, String email, String password, String comments, boolean active) {
        String sql = "INSERT INTO users (" +
                     "    PKID, APPLICATIONNAME, EMAIL, PASSWORD, COMMENTS, " +
                     "    IS_APPROVED, IS_ACTIVE, IS_LOCKEDOUT, ISAPPROVED, " +
                     "    CREATIONDATE, LASTPASSWORDCHANGEDDATE, FAILEDPASSWORDATTEMPTCOUNT, " +
                     "    EMPNUMBER, USERNAME, USERTYPE" +
                     ") VALUES (" +
                     "    CONCAT('USR-', ?), 'Corporate Security Portal', ?, ?, ?, " +
                     "    ?, ?, 0, ?, " +
                     "    NOW(), NOW(), 0, " +
                     "    ?, ?, NULL" +
                     ")";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            ps.setString(2, email != null ? email : username + "@arde.gov.in");
            ps.setString(3, password != null ? password : "Test@123");
            ps.setString(4, comments != null ? comments : "Keycloak registered user");
            ps.setInt(5, active ? 1 : 0);
            ps.setInt(6, active ? 1 : 0);
            ps.setString(7, active ? "Y" : "N");
            ps.setInt(8, empNumber);
            ps.setString(9, username);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error creating user EMPNUMBER: %d, USERNAME: %s in database", empNumber, username);
            return false;
        }
    }

    public boolean updateLastLogin(int empNumber) {
        String sql = "UPDATE users SET LASTLOGINDATE = NOW(), LASTACTIVITYDATE = NOW(), FAILEDPASSWORDATTEMPTCOUNT = 0 WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating LASTLOGINDATE for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updatePassword(int empNumber, String password) {
        String sql = "UPDATE users SET PASSWORD = ?, LASTPASSWORDCHANGEDDATE = NOW(), FAILEDPASSWORDATTEMPTCOUNT = 0 WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, password);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating password for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateUsername(int empNumber, String username) {
        String sql = "UPDATE users SET USERNAME = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating username for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateEmail(int empNumber, String email) {
        String sql = "UPDATE users SET EMAIL = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, email);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating email for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateApplicationName(int empNumber, String applicationName) {
        String sql = "UPDATE users SET APPLICATIONNAME = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, applicationName);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating APPLICATIONNAME for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateComments(int empNumber, String comments) {
        String sql = "UPDATE users SET COMMENTS = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, comments);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating COMMENTS for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updatePasswordQuestion(int empNumber, String question) {
        String sql = "UPDATE users SET PASSWORDQUESTION = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, question);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating PASSWORDQUESTION for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updatePasswordAnswer(int empNumber, String answer) {
        String sql = "UPDATE users SET PASSWORDANSWER = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, answer);
            ps.setInt(2, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating PASSWORDANSWER for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateApproved(int empNumber, boolean approved) {
        String sql = "UPDATE users SET IS_APPROVED = ?, ISAPPROVED = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, approved ? 1 : 0);
            ps.setString(2, approved ? "Y" : "N");
            ps.setInt(3, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating IS_APPROVED for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean updateStatus(int empNumber, boolean active) {
        String sql = "UPDATE users SET IS_ACTIVE = ?, IS_LOCKEDOUT = ? WHERE EMPNUMBER = ?";
        try (Connection conn = getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, active ? 1 : 0);
            ps.setInt(2, active ? 0 : 1);
            ps.setInt(3, empNumber);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            logger.errorf(e, "Error updating status for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    public boolean deleteUser(int empNumber) {
        String delUir = "DELETE FROM userinroles WHERE EMPLOYEE_NUMBER = ?";
        String delUor = "DELETE FROM userin_org_roles WHERE EMPLOYEE_NUMBER = ?";
        String delUgr = "DELETE FROM useringrouproles WHERE EMPLOYEE_NUMBER = ?";
        String delTasks = "DELETE FROM tasks WHERE ASSIGNED_BY = ? OR ASSIGNED_TO = ?";
        String delUser = "DELETE FROM users WHERE EMPNUMBER = ?";

        try (Connection conn = getConnection()) {
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement ps = conn.prepareStatement(delUir)) {
                    ps.setInt(1, empNumber);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delUor)) {
                    ps.setInt(1, empNumber);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delUgr)) {
                    ps.setInt(1, empNumber);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(delTasks)) {
                    ps.setInt(1, empNumber);
                    ps.setInt(2, empNumber);
                    ps.executeUpdate();
                }
                int deleted;
                try (PreparedStatement ps = conn.prepareStatement(delUser)) {
                    ps.setInt(1, empNumber);
                    deleted = ps.executeUpdate();
                }
                conn.commit();
                return deleted > 0;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            logger.errorf(e, "Error executing hard delete for EMPNUMBER: %d", empNumber);
            return false;
        }
    }

    @Override
    public void close() {
        // Resources are closed per-query using try-with-resources.
    }

    // ─────────────────────────────────────────────────────────────
    // Helper Mapper
    // ─────────────────────────────────────────────────────────────

    private ArdeUser mapRowToUser(ResultSet rs) throws SQLException {
        int empNumber = rs.getInt("EMPNUMBER");
        String email = rs.getString("EMAIL");
        String password = rs.getString("PASSWORD");
        boolean active = rs.getInt("IS_ACTIVE") == 1;
        boolean locked = rs.getInt("IS_LOCKEDOUT") == 1;

        int dcodeVal = rs.getInt("DCODE");
        Integer dcode = rs.wasNull() ? null : dcodeVal;

        String username = rs.getString("USERNAME");
        Timestamp creation = rs.getTimestamp("CREATIONDATE");
        Timestamp lastLogin = rs.getTimestamp("LASTLOGINDATE");
        int failedAttempts = rs.getInt("FAILEDPASSWORDATTEMPTCOUNT");
        String applicationName = rs.getString("APPLICATIONNAME");
        String comments = rs.getString("COMMENTS");
        String passwordQuestion = rs.getString("PASSWORDQUESTION");
        String passwordAnswer = rs.getString("PASSWORDANSWER");
        boolean approved = rs.getInt("IS_APPROVED") == 1;

        return new ArdeUser(
                empNumber,
                email,
                password,
                active,
                locked,
                dcode,
                username,
                creation,
                lastLogin,
                failedAttempts,
                applicationName,
                comments,
                passwordQuestion,
                passwordAnswer,
                approved
        );
    }
}
