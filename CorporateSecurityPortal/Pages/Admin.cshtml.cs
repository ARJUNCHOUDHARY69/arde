using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Security Administration Workspace.
/// Restricted strictly to users possessing the 'Security Administrator' role (e.g. Employee 1001 - Anita Sharma).
/// Guarded by the 'RequireSecAdmin' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireSecAdmin")]
public class AdminModel : PageModel
{
    public void OnGet()
    {
    }
}
