// ==============================================================================
// ArDeSecurity Corporate Security Portal - ASP.NET Core (.NET 10)
// ==============================================================================
// Architecture:
//   - Secures web routes using OpenID Connect (OIDC) with PKCE via Keycloak 26.
//   - Decodes 3-tier enterprise RBAC claims via KeycloakClaimsTransformer.
//   - Dynamically guards endpoints based on organizational roles:
//       * /Admin   -> Security Administrator
//       * /Audit   -> Security Auditor
//       * /Analyst -> Security Analyst
//       * /AppUser -> Application User
//       * /Assets  -> Asset Manager
//       * /Network -> Network Administrator
// ==============================================================================

using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using CorporateSecurityPortal;
using Microsoft.AspNetCore.Authentication;

// Load .env configuration if present (preserves 100% backward compatibility)
DotEnvLoader.Load();

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddConsole();

builder.Services.AddRazorPages();

// --- Keycloak Claims Transformer (maps JWT 3-tier roles -> native .NET roles) ---
builder.Services.AddTransient<IClaimsTransformation, KeycloakClaimsTransformer>();

// --- Authentication Services Setup ---
builder.Services.AddAuthentication(options =>
{
    // Local session state stored in secure cookie
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    // Unauthenticated requests are challenged via Keycloak OpenID Connect
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(options =>
{
    // Redirect endpoint when authenticated user lacks required role
    options.AccessDeniedPath = "/AccessDenied";
})
.AddOpenIdConnect(options =>
{
    var kc = builder.Configuration.GetSection("Keycloak");
    var envAuthority = Environment.GetEnvironmentVariable("KEYCLOAK_AUTHORITY");
    var envClientId = Environment.GetEnvironmentVariable("KEYCLOAK_CLIENT_ID");
    var envClientSecret = Environment.GetEnvironmentVariable("KEYCLOAK_CLIENT_SECRET");

    // Keycloak Realm discovery endpoint (e.g. http://localhost:8080/realms/ARDE)
    options.Authority = !string.IsNullOrWhiteSpace(envAuthority) ? envAuthority : kc["Authority"];
    options.ClientId = !string.IsNullOrWhiteSpace(envClientId) ? envClientId : kc["ClientId"];
    if (!string.IsNullOrWhiteSpace(envClientSecret))
    {
        options.ClientSecret = envClientSecret;
    }
    
    // OIDC Authorization Code Flow with PKCE
    options.ResponseType = OpenIdConnectResponseType.Code;
    options.SaveTokens = true;
    options.GetClaimsFromUserInfoEndpoint = true;
    options.RequireHttpsMetadata = false; // Dev environment mode

    // Standard OIDC Scopes
    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");
    options.Scope.Add("roles");

    // Map username identity to preferred_username (Employee Number)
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
                    // Consolidate all custom claims from Access Token to the Principal Identity
                    foreach (var claim in jwt.Claims)
                    {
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

// --- Authorization Policies (3-Tier RBAC Role Enforcement) ---
builder.Services.AddAuthorization(options =>
{
    // 1. Security Administrator (Anita Sharma - 1001)
    options.AddPolicy("RequireSecAdmin",
        p => p.RequireRole("Security Administrator"));

    // 2. Security Auditor (Rahul Mehta - 1002, Meera Iyer - 1008)
    options.AddPolicy("RequireAuditor",
        p => p.RequireRole("Security Auditor"));

    // 3. Asset Manager (Priya Nair - 1003)
    options.AddPolicy("RequireAssetMgr",
        p => p.RequireRole("Asset Manager"));

    // 4. Network Administrator (Vikram Rao - 1004)
    options.AddPolicy("RequireNetAdmin",
        p => p.RequireRole("Network Administrator"));

    // 5. Security Analyst (Neha Kapoor - 1005)
    options.AddPolicy("RequireAnalyst",
        p => p.RequireRole("Security Analyst"));

    // 6. Application User (Arjun Patel - 1006)
    options.AddPolicy("RequireAppUser",
        p => p.RequireRole("Application User"));
});

var app = builder.Build();

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();

// Authentication validates the identity; Authorization enforces policy rules
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();

// Single Sign-Out (SSO Logout): Terminates both local cookie and Keycloak session
app.MapGet("/Logout", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme);
});

app.Run();
