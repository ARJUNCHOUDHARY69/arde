package org.arde.keycloak;

import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.storage.UserStorageProviderFactory;

import java.util.List;

/**
 * Factory for creating instances of ArdeUserStorageProvider.
 * Exposes database connection configuration properties in Keycloak Admin Console.
 */
public class ArdeUserStorageProviderFactory implements UserStorageProviderFactory<ArdeUserStorageProvider> {

    public static final String PROVIDER_ID = "arde-user-storage";

    protected static final List<ProviderConfigProperty> configMetadata;

    static {
        configMetadata = ProviderConfigurationBuilder.create()
                .property().name("jdbcUrl")
                .label("JDBC URL")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue("jdbc:mysql://localhost:3306/ardesecurity?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC")
                .helpText("MySQL JDBC Connection URL")
                .add()
                .property().name("dbUser")
                .label("Database Username")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue("keycloak_ro")
                .helpText("MySQL username with read-only SELECT permissions")
                .add()
                .property().name("dbPassword")
                .label("Database Password")
                .type(ProviderConfigProperty.PASSWORD)
                .defaultValue("Kc@ArDe2026!")
                .helpText("MySQL password for the user storage provider")
                .add()
                .build();
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configMetadata;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public ArdeUserStorageProvider create(KeycloakSession session, ComponentModel model) {
        String jdbcUrl = model.get("jdbcUrl");
        String dbUser = model.get("dbUser");
        String dbPassword = model.get("dbPassword");

        if (jdbcUrl == null || jdbcUrl.trim().isEmpty()) {
            jdbcUrl = ArdeEnvLoader.get("DB_JDBC_URL", "jdbc:mysql://localhost:3306/ardesecurity?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC");
        }
        if (dbUser == null || dbUser.trim().isEmpty()) {
            dbUser = ArdeEnvLoader.get("DB_USER", "keycloak_ro");
        }
        if (dbPassword == null || dbPassword.trim().isEmpty()) {
            dbPassword = ArdeEnvLoader.get("DB_PASSWORD", "Kc@ArDe2026!");
        }

        ArdeDbAdapter db = new ArdeDbAdapter(jdbcUrl, dbUser, dbPassword);
        return new ArdeUserStorageProvider(session, model, db);
    }
}
