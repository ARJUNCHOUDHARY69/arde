using System.Security.Claims;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CorporateSecurityPortal.Pages;

public class AccessDeniedModel : PageModel
{
    public List<string> UserRoles { get; set; } = new();

    public void OnGet()
    {
        if (User.Identity is ClaimsIdentity identity)
        {
            UserRoles = identity.FindAll(ClaimTypes.Role)
                              .Select(c => c.Value)
                              .ToList();
        }
    }
}
