using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

/// <summary>
/// Cross-Application Endpoint: Asset Management.
/// Restricted to users possessing the 'Asset Manager' role (e.g. Employee 1003 - Priya Nair).
/// Guarded by the 'RequireAssetMgr' authorization policy declared in Program.cs.
/// </summary>
[Authorize(Policy = "RequireAssetMgr")]
public class AssetsModel : PageModel
{
    public void OnGet()
    {
    }
}
