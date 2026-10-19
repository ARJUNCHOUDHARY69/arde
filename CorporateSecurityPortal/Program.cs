using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using CorporateSecurityPortal;
using Microsoft.AspNetCore.Authentication;

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddConsole();

builder.Services.AddRazorPages();

// --- Keycloak Claims Transformer (maps JWT roles -> .NET roles) ---
builder.Services.AddTransient<IClaimsTransformation, KeycloakClaimsTransformer>();

// --- Authentication ---
builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(options =>
{
    options.AccessDeniedPath = "/AccessDenied";
})
.AddOpenIdConnect(options =>
{
    var kc = builder.Configuration.GetSection("Keycloak");
    options.Authority = kc["Authority"];           // http://localhost:8080/realms/ARDE
    options.ClientId = kc["ClientId"];             // corporate-security-portal
    options.ResponseType = OpenIdConnectResponseType.Code;
    options.SaveTokens = true;
    options.GetClaimsFromUserInfoEndpoint = true;
    options.RequireHttpsMetadata = false;          // dev only

    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");
    options.Scope.Add("roles");

    options.TokenValidationParameters.NameClaimType = "preferred_username";

    options.Events = new OpenIdConnectEvents
    {
        OnTokenValidated = context =>
        {
            var accessToken = context.TokenEndpointResponse?.AccessToken;
            if (!string.IsNullOrEmpty(accessToken))
            {
                var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
                var jwt = handler.ReadJwtToken(accessToken);
                var identity = context.Principal?.Identity as System.Security.Claims.ClaimsIdentity;
                
                if (identity != null)
                {
                    // Copy all claims from Access Token to the Principal
                    foreach (var claim in jwt.Claims)
                    {
                        // Avoid duplicating claims already present from ID Token
                        if (!identity.HasClaim(c => c.Type == claim.Type && c.Value == claim.Value))
                        {
                            identity.AddClaim(claim);
                        }
                    }
                }
            }
            return Task.CompletedTask;
        },
        OnRemoteFailure = context =>
        {
            context.Response.Redirect("/?error=" + System.Net.WebUtility.UrlEncode(context.Failure?.Message));
            context.HandleResponse();
            return Task.CompletedTask;
        }
    };
});

// --- Authorization Policies (one per RBAC role) ---
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("RequireSecAdmin",
        p => p.RequireRole("Security Administrator"));
    options.AddPolicy("RequireAuditor",
        p => p.RequireRole("Security Auditor"));
    options.AddPolicy("RequireAssetMgr",
        p => p.RequireRole("Asset Manager"));
    options.AddPolicy("RequireNetAdmin",
        p => p.RequireRole("Network Administrator"));
    options.AddPolicy("RequireAnalyst",
        p => p.RequireRole("Security Analyst"));
    options.AddPolicy("RequireAppUser",
        p => p.RequireRole("Application User"));
});

var app = builder.Build();

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();

app.MapGet("/Logout", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme);
});

app.Run();
