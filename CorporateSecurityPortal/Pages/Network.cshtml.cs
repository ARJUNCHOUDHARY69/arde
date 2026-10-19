using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

[Authorize(Policy = "RequireNetAdmin")]
public class NetworkModel : PageModel
{
    public void OnGet()
    {
    }
}
