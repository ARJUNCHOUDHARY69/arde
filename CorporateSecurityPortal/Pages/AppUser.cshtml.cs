using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Employee Self-Service Workspace.
/// Accessible to all enterprise staff possessing the 'Application User' role (e.g. Employee 1006 - Arjun Patel).
/// Guarded by the 'RequireAppUser' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireAppUser")]
public class AppUserModel : PageModel
{
    public void OnGet()
    {
    }
}
