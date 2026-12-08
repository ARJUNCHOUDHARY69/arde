using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Cross-Application Endpoint: Network Monitoring.
/// Restricted to users possessing the 'Network Administrator' role (e.g. Employee 1004 - Vikram Rao).
/// Guarded by the 'RequireNetAdmin' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireNetAdmin")]
public class NetworkModel : PageModel
{
    public void OnGet()
    {
    }
}
