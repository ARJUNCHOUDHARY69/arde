package org.arde.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.util.Set;

/**
 * EventListenerProvider to intercept Keycloak admin events (e.g. Group Deletion)
 * and synchronize removals immediately into MySQL ardesecurity.
 */
public class ArdeEventListenerProvider implements EventListenerProvider {

    private static final Logger logger = Logger.getLogger(ArdeEventListenerProvider.class);
    private final KeycloakSession session;
    private final ArdeDbAdapter db;

    public ArdeEventListenerProvider(KeycloakSession session, ArdeDbAdapter db) {
        this.session = session;
        this.db = db;
    }

    @Override
    public void onEvent(Event event) {
        // Normal user authentication events
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        if (event == null || db == null) {
            return;
        }

        if (event.getResourceType() == ResourceType.GROUP) {
            logger.infof("AdminEvent on GROUP: op=%s path=%s", event.getOperationType(), event.getResourcePath());
            if (event.getOperationType() == OperationType.DELETE) {
                RealmModel realm = session.getContext().getRealm();
                if (realm == null && event.getRealmId() != null) {
                    realm = session.realms().getRealm(event.getRealmId());
                }
                if (realm != null) {
                    Set<Integer> activeCodes = ArdeUserStorageProvider.getActiveKeycloakGroupCodes(realm);
                    db.cleanupOrphanedGroups(activeCodes);
                }
            }
        } else if (event.getResourceType() == ResourceType.CLIENT) {
            logger.infof("AdminEvent on CLIENT: op=%s path=%s", event.getOperationType(), event.getResourcePath());
            RealmModel realm = session.getContext().getRealm();
            if (realm == null && event.getRealmId() != null) {
                realm = session.realms().getRealm(event.getRealmId());
            }
            if (realm != null) {
                if (event.getOperationType() == OperationType.CREATE && event.getResourcePath() != null) {
                    String[] parts = event.getResourcePath().split("/");
                    if (parts.length >= 2) {
                        String clientUuid = parts[1];
                        org.keycloak.models.ClientModel client = realm.getClientById(clientUuid);
                        if (client != null) {
                            db.findOrCreateApplication(client.getClientId(), client.getName());
                        }
                    }
                } else if (event.getOperationType() == OperationType.DELETE) {
                    java.util.Set<String> activeClients = new java.util.HashSet<>();
                    realm.getClientsStream().forEach(c -> {
                        if (c.getClientId() != null) activeClients.add(c.getClientId());
                        if (c.getName() != null) activeClients.add(c.getName());
                    });
                    db.cleanupOrphanedApplications(activeClients);
                }
            }
        } else if (event.getResourceType() == ResourceType.CLIENT_ROLE) {
            logger.infof("AdminEvent on CLIENT_ROLE: op=%s path=%s", event.getOperationType(), event.getResourcePath());
            if (event.getResourcePath() != null) {
                String[] parts = event.getResourcePath().split("/");
                if (parts.length >= 2) {
                    String clientUuid = parts[1];
                    RealmModel realm = session.getContext().getRealm();
                    if (realm == null && event.getRealmId() != null) {
                        realm = session.realms().getRealm(event.getRealmId());
                    }
                    if (realm != null) {
                        org.keycloak.models.ClientModel client = realm.getClientById(clientUuid);
                        if (client != null) {
                            if (event.getOperationType() == OperationType.CREATE) {
                                String roleName = parts.length >= 4 ? parts[3] : null;
                                if (roleName == null && event.getRepresentation() != null) {
                                    try {
                                        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"").matcher(event.getRepresentation());
                                        if (m.find()) roleName = m.group(1);
                                    } catch (Exception ignored) {}
                                }
                                if (roleName != null) {
                                    try {
                                        roleName = java.net.URLDecoder.decode(roleName, java.nio.charset.StandardCharsets.UTF_8);
                                    } catch (Exception ignored) {}
                                    int appId = db.findOrCreateApplication(client.getClientId(), client.getName());
                                    int roleId = db.findOrCreateRole(roleName, 2);
                                    db.findOrCreateAppRoleId(appId, roleId);
                                }
                            } else if (event.getOperationType() == OperationType.DELETE && parts.length >= 4) {
                                String roleName = parts[3];
                                try {
                                    roleName = java.net.URLDecoder.decode(roleName, java.nio.charset.StandardCharsets.UTF_8);
                                } catch (Exception ignored) {}
                                db.deleteAppRole(client.getClientId(), roleName);
                            }
                        }
                    }
                }
            }
        } else if (event.getResourceType() == ResourceType.REALM_ROLE) {
            logger.infof("AdminEvent on REALM_ROLE: op=%s path=%s", event.getOperationType(), event.getResourcePath());
            if (event.getOperationType() == OperationType.CREATE) {
                String roleName = null;
                if (event.getResourcePath() != null && event.getResourcePath().startsWith("roles/")) {
                    roleName = event.getResourcePath().substring("roles/".length());
                }
                if (roleName == null && event.getRepresentation() != null) {
                    try {
                        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"").matcher(event.getRepresentation());
                        if (m.find()) {
                            roleName = m.group(1);
                        }
                    } catch (Exception ignored) {}
                }
                if (roleName != null && !roleName.isBlank()) {
                    try {
                        roleName = java.net.URLDecoder.decode(roleName, java.nio.charset.StandardCharsets.UTF_8);
                    } catch (Exception ignored) {}
                    if (!roleName.equalsIgnoreCase("offline_access") &&
                        !roleName.equalsIgnoreCase("uma_authorization") &&
                        !roleName.toLowerCase().startsWith("default-roles-")) {
                        db.findOrCreateRole(roleName, 1);
                    }
                }
            } else if (event.getOperationType() == OperationType.DELETE && event.getResourcePath() != null) {
                String path = event.getResourcePath();
                if (path.startsWith("roles/")) {
                    String roleName = path.substring("roles/".length());
                    try {
                        roleName = java.net.URLDecoder.decode(roleName, java.nio.charset.StandardCharsets.UTF_8);
                    } catch (Exception ignored) {}
                    db.deleteRealmRole(roleName);
                }
            }
        }
    }

    @Override
    public void close() {
        if (db != null) {
            db.close();
        }
    }
}
