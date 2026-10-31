using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Security Analyst Telemetry & Triage Workspace.
/// Restricted to users possessing the 'Security Analyst' role (e.g. Employee 1005 - Neha Kapoor).
/// Guarded by the 'RequireAnalyst' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireAnalyst")]
public class AnalystModel : PageModel
{
    public void OnGet()
    {
    }
}
