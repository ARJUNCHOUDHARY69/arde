using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Security Audit & Compliance Workspace.
/// Restricted to users possessing the 'Security Auditor' role (e.g. Employee 1002 - Rahul Mehta, Employee 1008 - Meera Iyer).
/// Guarded by the 'RequireAuditor' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireAuditor")]
public class AuditModel : PageModel
{
    public void OnGet()
    {
    }
}
