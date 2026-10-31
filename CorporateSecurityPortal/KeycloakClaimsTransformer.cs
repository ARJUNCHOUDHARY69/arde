// ==============================================================================
// ArDeSecurity - Keycloak Claims Transformation Engine
// ==============================================================================
// Purpose:
//   Intercepts the incoming ClaimsPrincipal from Keycloak OIDC authentication
//   and transforms multi-tiered enterprise roles into native .NET ClaimTypes.Role.
//
// Extracts roles from:
//   1. Standard Keycloak Realm Roles (`realm_access.roles`)
//   2. Standard Keycloak Client Roles (`resource_access.{client}.roles`)
//   3. Layer 1 Application Roles (`arde_app_roles`)
//   4. Layer 2 Organizational Roles (`arde_org_roles`)
//   5. Layer 3 Department Group Roles (`arde_group_roles`)
//   6. Department Groups (`arde_groups` -> `groups`)
// ==============================================================================

using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;

namespace CorporateSecurityPortal;

public class KeycloakClaimsTransformer : IClaimsTransformation
{
    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        if (principal?.Identity is not ClaimsIdentity identity)
        {
            return Task.FromResult(principal ?? new ClaimsPrincipal());
        }

        var rolesToAdd = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var groupsToAdd = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void CollectRole(string? roleName)
        {
            if (string.IsNullOrWhiteSpace(roleName)) return;
            roleName = roleName.Trim();
            if (roleName == "[]" || roleName == "\"\"") return;

            // Handle JSON array format e.g. ["RoleA", "RoleB"]
            if (roleName.StartsWith("[") && roleName.EndsWith("]"))
            {
                try
                {
                    using var doc = JsonDocument.Parse(roleName);
                    if (doc.RootElement.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var elem in doc.RootElement.EnumerateArray())
                        {
                            if (elem.ValueKind == JsonValueKind.String)
                            {
                                CollectRole(elem.GetString());
                            }
                        }
                        return;
                    }
                }
                catch (JsonException)
                {
                    // Fall back to literal string if JSON parsing fails
                }
            }

            // Strip enclosing quotes if string was e.g. "\"Security Administrator\""
            if (roleName.Length >= 2 && roleName.StartsWith("\"") && roleName.EndsWith("\""))
            {
                roleName = roleName.Substring(1, roleName.Length - 2).Trim();
                if (string.IsNullOrWhiteSpace(roleName)) return;
            }

            rolesToAdd.Add(roleName);
        }

        void CollectGroup(string? groupName)
        {
            if (string.IsNullOrWhiteSpace(groupName)) return;
            groupName = groupName.Trim();
            if (groupName == "[]" || groupName == "\"\"") return;

            if (groupName.StartsWith("[") && groupName.EndsWith("]"))
            {
                try
                {
                    using var doc = JsonDocument.Parse(groupName);
                    if (doc.RootElement.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var elem in doc.RootElement.EnumerateArray())
                        {
                            if (elem.ValueKind == JsonValueKind.String)
                            {
                                CollectGroup(elem.GetString());
                            }
                        }
                        return;
                    }
                }
                catch (JsonException)
                {
                    // Fall back to literal string if JSON parsing fails
                }
            }

            if (groupName.Length >= 2 && groupName.StartsWith("\"") && groupName.EndsWith("\""))
            {
                groupName = groupName.Substring(1, groupName.Length - 2).Trim();
                if (string.IsNullOrWhiteSpace(groupName)) return;
            }

            groupsToAdd.Add(groupName);
        }

        // 1. Extract realm_access.roles
        var realmAccess = principal.FindFirst("realm_access")?.Value;
        if (!string.IsNullOrWhiteSpace(realmAccess))
        {
            try
            {
                using var doc = JsonDocument.Parse(realmAccess);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("roles", out var roles) &&
                    roles.ValueKind == JsonValueKind.Array)
                {
                    foreach (var role in roles.EnumerateArray())
                    {
                        if (role.ValueKind == JsonValueKind.String)
                        {
                            CollectRole(role.GetString());
                        }
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore malformed JSON in realm_access
            }
        }

        // 2. Extract resource_access.{client}.roles (client-specific roles)
        var resourceAccess = principal.FindFirst("resource_access")?.Value;
        if (!string.IsNullOrWhiteSpace(resourceAccess))
        {
            try
            {
                using var doc = JsonDocument.Parse(resourceAccess);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    foreach (var client in doc.RootElement.EnumerateObject())
                    {
                        if (client.Value.ValueKind == JsonValueKind.Object &&
                            client.Value.TryGetProperty("roles", out var clientRoles) &&
                            clientRoles.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var role in clientRoles.EnumerateArray())
                            {
                                if (role.ValueKind == JsonValueKind.String)
                                {
                                    CollectRole(role.GetString());
                                }
                            }
                        }
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore malformed JSON in resource_access
            }
        }

        // 3. Extract 3-tier RBAC claims and standard OIDC/JWT role claims
        // Materialize using .ToList() to prevent InvalidOperationException: Collection was modified
        string[] roleClaimTypes =
        [
            "arde_roles",
            "arde_org_roles",
            "arde_app_roles",
            "arde_group_roles",
            "roles",
            "role"
        ];

        foreach (var claimType in roleClaimTypes)
        {
            foreach (var claim in principal.FindAll(claimType).ToList())
            {
                CollectRole(claim.Value);
            }
        }

        // 4. Extract groups (e.g. arde_groups from SPI)
        foreach (var claim in principal.FindAll("arde_groups").ToList())
        {
            CollectGroup(claim.Value);
        }

        // 5. Add newly discovered roles and groups to identity (mutation phase completely isolated from discovery phase)
        var roleType = identity.RoleClaimType ?? ClaimTypes.Role;

        foreach (var role in rolesToAdd)
        {
            if (!identity.HasClaim(c => string.Equals(c.Type, roleType, StringComparison.OrdinalIgnoreCase) &&
                                        string.Equals(c.Value, role, StringComparison.OrdinalIgnoreCase)))
            {
                identity.AddClaim(new Claim(roleType, role));
            }

            if (roleType != ClaimTypes.Role &&
                !identity.HasClaim(c => string.Equals(c.Type, ClaimTypes.Role, StringComparison.OrdinalIgnoreCase) &&
                                        string.Equals(c.Value, role, StringComparison.OrdinalIgnoreCase)))
            {
                identity.AddClaim(new Claim(ClaimTypes.Role, role));
            }
        }

        foreach (var group in groupsToAdd)
        {
            if (!identity.HasClaim(c => string.Equals(c.Type, "groups", StringComparison.OrdinalIgnoreCase) &&
                                        string.Equals(c.Value, group, StringComparison.OrdinalIgnoreCase)))
            {
                identity.AddClaim(new Claim("groups", group));
            }
        }

        return Task.FromResult(principal);
    }
}
