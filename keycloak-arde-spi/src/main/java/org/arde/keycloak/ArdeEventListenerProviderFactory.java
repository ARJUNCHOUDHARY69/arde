package org.arde.keycloak;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Factory for ArdeEventListenerProvider.
 */
public class ArdeEventListenerProviderFactory implements EventListenerProviderFactory {

    public static final String ID = "arde-event-listener";

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        ArdeDbAdapter db = new ArdeDbAdapter();
        return new ArdeEventListenerProvider(session, db);
    }

    @Override
    public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}

    @Override
    public String getId() {
        return ID;
    }
}
