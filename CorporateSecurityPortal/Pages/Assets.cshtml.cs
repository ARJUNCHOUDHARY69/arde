using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

[Authorize(Policy = "RequireAssetMgr")]
public class AssetsModel : PageModel
{
    public void OnGet()
    {
    }
}
