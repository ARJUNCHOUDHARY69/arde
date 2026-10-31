using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

[Authorize]
public class DashboardModel : PageModel
{
    public string Name { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;

    // 3-Tier Enterprise Role Segregation (Simple & Clear)
    public List<string> OrgRoles { get; set; } = new();      // Layer 2: Organizational / Realm Roles
    public List<string> AppRoles { get; set; } = new();      // Layer 1: Application (Client) Roles
    public List<string> GroupRoles { get; set; } = new();    // Layer 3: Department Group Roles
    public List<string> SystemRoles { get; set; } = new();   // Keycloak internal infrastructure roles
    public List<string> Groups { get; set; } = new();        // Department names
    public List<Claim> AllClaims { get; set; } = new();

    public void OnGet()
    {
        if (User.Identity is ClaimsIdentity identity)
        {
            Name = identity.FindFirst("name")?.Value 
                ?? identity.FindFirst(ClaimTypes.Name)?.Value 
                ?? identity.FindFirst("preferred_username")?.Value 
                ?? string.Empty;

            Username = identity.FindFirst("preferred_username")?.Value 
                ?? identity.FindFirst("emp_number")?.Value
                ?? identity.FindFirst(ClaimTypes.NameIdentifier)?.Value 
                ?? string.Empty;

            Email = identity.FindFirst(ClaimTypes.Email)?.Value 
                ?? identity.FindFirst("email")?.Value 
                ?? string.Empty;

            void CollectClaims(string claimType, HashSet<string> targetSet)
            {
                foreach (var claim in identity.FindAll(claimType))
                {
                    var val = claim.Value?.Trim();
                    if (string.IsNullOrWhiteSpace(val) || val == "[]" || val == "\"\"") continue;

                    if (val.StartsWith("[") && val.EndsWith("]"))
                    {
                        try
                        {
                            var parsed = JsonSerializer.Deserialize<List<string>>(val);
                            if (parsed != null)
                            {
                                foreach (var p in parsed)
                                {
                                    var cleaned = CleanRoleString(p);
                                    if (!string.IsNullOrWhiteSpace(cleaned)) targetSet.Add(cleaned);
                                }
                            }
                        }
                        catch
                        {
                            var cleaned = CleanRoleString(val);
                            if (!string.IsNullOrWhiteSpace(cleaned)) targetSet.Add(cleaned);
                        }
                    }
                    else
                    {
                        var cleaned = CleanRoleString(val);
                        if (!string.IsNullOrWhiteSpace(cleaned)) targetSet.Add(cleaned);
                    }
                }
            }

            string CleanRoleString(string role)
            {
                role = role.Trim();
                if (role.Length >= 2 && role.StartsWith("\"") && role.EndsWith("\""))
                    role = role.Substring(1, role.Length - 2).Trim();
                return role;
            }

            // 1. Collect directly from custom SPI 3-tier token claims if available
            var orgSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var appSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var grpRoleSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var deptSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sysSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            CollectClaims("arde_org_roles", orgSet);
            CollectClaims("arde_app_roles", appSet);
            CollectClaims("arde_group_roles", grpRoleSet);
            CollectClaims("groups", deptSet);
            CollectClaims("arde_groups", deptSet);

            // 2. Also examine all ClaimTypes.Role to categorize everything cleanly
            var allRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectClaims(ClaimTypes.Role, allRoles);
            CollectClaims("roles", allRoles);

            var systemRoleNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "offline_access",
                "uma_authorization",
                "manage-account",
                "manage-account-links",
                "view-profile",
                "default-roles-arde"
            };

            var masterOrgRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "Security Administrator",
                "Security Auditor",
                "Asset Manager",
                "Network Administrator",
                "Security Analyst",
                "Application User"
            };

            foreach (var r in allRoles)
            {
                if (systemRoleNames.Contains(r))
                {
                    sysSet.Add(r);
                }
                else if (r.Contains(".Corporate Security Portal") || 
                         r.Contains(".Security Agent Console") || 
                         r.Contains(".Asset Management") || 
                         r.Contains(".Audit Manager") || 
                         r.Contains(".Network Monitor"))
                {
                    appSet.Add(r);
                }
                else if (r.Contains(".Security") || 
                         r.Contains(".Networking") || 
                         r.Contains(".Applications") || 
                         r.Contains(".Audit"))
                {
                    grpRoleSet.Add(r);
                }
                else if (masterOrgRoles.Contains(r))
                {
                    orgSet.Add(r);
                }
            }

            // Clean department name prefixes (e.g. "/Security" -> "Security")
            Groups = deptSet.Select(g => g.TrimStart('/')).Distinct().OrderBy(g => g).ToList();
            OrgRoles = orgSet.OrderBy(r => r).ToList();
            AppRoles = appSet.OrderBy(r => r).ToList();
            GroupRoles = grpRoleSet.OrderBy(r => r).ToList();
            SystemRoles = sysSet.OrderBy(r => r).ToList();

            AllClaims = identity.Claims.OrderBy(c => c.Type).ToList();
        }
    }
}
