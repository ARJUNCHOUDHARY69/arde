using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

[Authorize(Policy = "RequireSecAdmin")]
public class AdminModel : PageModel
{
    public void OnGet()
    {
    }
}
