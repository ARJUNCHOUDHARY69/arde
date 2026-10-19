using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

[Authorize(Policy = "RequireAuditor")]
public class AuditModel : PageModel
{
    public void OnGet()
    {
    }
}
