package org.arde.keycloak;

import org.arde.keycloak.model.*;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.mappers.*;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.representations.IDToken;

import java.util.*;

/**
 * Protocol mapper that enriches Keycloak tokens with 3 RBAC role layers
 * (Application Roles, Organization Roles, Group Roles) directly from the database.
 */
public class ArdeRoleMapperProvider extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {

    private static final Logger logger = Logger.getLogger(ArdeRoleMapperProvider.class);

    public static final String PROVIDER_ID = "arde-role-mapper";

    private static final List<ProviderConfigProperty> configProperties;

    static {
        configProperties = ProviderConfigurationBuilder.create()
                .property().name("claim.name")
                .label("Token Claim Name")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue("arde_roles")
                .helpText("Name of the claim where consolidated 3-tier roles will be injected")
                .add()
                .build();
        OIDCAttributeMapperHelper.addAttributeConfig(configProperties, ArdeRoleMapperProvider.class);
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "ArDe 3-Tier RBAC Role Mapper";
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getHelpText() {
        return "Enriches OIDC tokens with 3 RBAC role layers (Application Roles, Organization Roles, and Group Roles) from the ardesecurity database.";
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel,
                            UserSessionModel userSession, KeycloakSession session,
                            ClientSessionContext clientSessionCtx) {

        UserModel user = userSession.getUser();
        if (user == null) {
            return;
        }

        int empNumber = -1;
        try {
            empNumber = Integer.parseInt(user.getUsername());
        } catch (NumberFormatException e) {
            String empAttr = user.getFirstAttribute("empNumber");
            if (empAttr != null) {
                try {
                    empNumber = Integer.parseInt(empAttr);
                } catch (NumberFormatException ignored) {}
            }
        }

        if (empNumber <= 0) {
            logger.warnf("Could not extract numerical EMPNUMBER for user: %s", user.getUsername());
            return;
        }

        // Retrieve DB connection settings from realm components, .env, or fallback defaults
        String jdbcUrl = ArdeEnvLoader.get("DB_JDBC_URL", "jdbc:mysql://localhost:3306/ardesecurity?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC");
        String dbUser = ArdeEnvLoader.get("DB_USER", "keycloak_ro");
        String dbPass = ArdeEnvLoader.get("DB_PASSWORD", "Kc@ArDe2026!");

        RealmModel realm = userSession.getRealm();
        for (ComponentModel c : realm.getComponentsStream("org.keycloak.storage.UserStorageProvider").toList()) {
            if ("arde-user-storage".equals(c.getProviderId())) {
                String u = c.get("jdbcUrl");
                String us = c.get("dbUser");
                String p = c.get("dbPassword");
                if (u != null && !u.isBlank()) jdbcUrl = u;
                if (us != null && !us.isBlank()) dbUser = us;
                if (p != null) dbPass = p;
                break;
            }
        }

        try (ArdeDbAdapter db = new ArdeDbAdapter(jdbcUrl, dbUser, dbPass)) {
            // Layer 1: Application Roles
            List<ArdeAppRole> appRoles = db.getApplicationRoles(empNumber);
            List<String> appRoleNames = new ArrayList<>();
            for (ArdeAppRole ar : appRoles) {
                appRoleNames.add(ar.getRoleName() + "." + ar.getApplicationName());
            }

            // Layer 2: Org Roles + Auto-cascade to matching Application Roles
            List<ArdeOrgRole> orgRoles = db.getOrgRoles(empNumber);
            List<String> orgRoleNames = new ArrayList<>();
            for (ArdeOrgRole or : orgRoles) {
                orgRoleNames.add(or.getRoleName());
                for (ClientModel c : realm.getClientsStream().toList()) {
                    if (c.getRole(or.getRoleName()) != null) {
                        String appTitle = c.getName() != null && !c.getName().isBlank() ? c.getName() : c.getClientId();
                        String appRole = or.getRoleName() + "." + appTitle;
                        if (!appRoleNames.contains(appRole)) {
                            appRoleNames.add(appRole);
                        }
                    }
                }
            }

            // Layer 3: Group Roles
            List<ArdeGroupRole> groupRoles = db.getGroupRoles(empNumber);
            List<String> groupRoleNames = new ArrayList<>();
            Set<String> groupNames = new LinkedHashSet<>();
            for (ArdeGroupRole gr : groupRoles) {
                String groupName = gr.getGroupName();
                if (gr.getRoleName() != null && !gr.getRoleName().isBlank()) {
                    groupRoleNames.add(gr.getRoleName() + "." + groupName);
                }
                groupNames.add(groupName);
            }

            // Consolidated list of 3-tier roles
            List<String> allRoles = new ArrayList<>();
            allRoles.addAll(appRoleNames);
            allRoles.addAll(orgRoleNames);
            allRoles.addAll(groupRoleNames);

            String claimName = mappingModel.getConfig().getOrDefault("claim.name", "arde_roles");

            // Set token claims
            token.getOtherClaims().put("emp_number", empNumber);
            token.getOtherClaims().put(claimName, allRoles);
            token.getOtherClaims().put("arde_app_roles", appRoleNames);
            token.getOtherClaims().put("arde_org_roles", orgRoleNames);
            token.getOtherClaims().put("arde_group_roles", groupRoleNames);
            token.getOtherClaims().put("arde_groups", new ArrayList<>(groupNames));
            token.getOtherClaims().put("groups", new ArrayList<>(groupNames));

        } catch (Exception e) {
            logger.errorf(e, "Error evaluating ArDe roles in token mapper for empNumber %d", empNumber);
        }
    }
}
