using MySafeVault.Models;
using MySafeVault.Services;
using MySafeVault.Utils;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

var builder = WebApplication.CreateBuilder(args);

// Register in-memory user repository as a singleton so it lives for the app lifetime
builder.Services.AddSingleton<IUserRepository, InMemoryUserRepository>();

// Register in-memory auth manager as singleton so stored credentials persist across scopes
builder.Services.AddSingleton<IAuthManager, InMemoryAuthManager>();

// Configure cookie authentication
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/login";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Lax;
    });

// Register password hasher
builder.Services.AddSingleton<MySafeVault.Services.PasswordHasher>();

// Add authorization services with roles
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("RequireAdminRole", policy =>
        policy.RequireRole("Admin"));
    options.AddPolicy("RequireUserRole", policy =>
        policy.RequireRole("User"));
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "Hello World!");

// Login page (simple HTML form)
app.MapGet("/login", (HttpContext http) =>
{
    var loginHtml = "<!doctype html>\n" +
                    "<html>\n" +
                    "  <head><meta charset=\"utf-8\"><title>Login</title></head>\n" +
                    "  <body>\n" +
                    "    <h1>Login</h1>\n" +
                    "    <form method=\"post\" action=\"/login\">\n" +
                    "      <label>Username: <input name=\"username\" /></label><br/>\n" +
                    "      <label>Password: <input name=\"password\" type=\"password\"/></label><br/>\n" +
                    "      <button type=\"submit\">Sign in</button>\n" +
                    "    </form>\n" +
                    "    <p>Don't have an account? <a href=\"/register\">Register here</a></p>\n" +
                    "  </body>\n" +
                    "</html>\n";
    return Results.Content(loginHtml, "text/html");
});

// Handle login submissions
app.MapPost("/login", async (HttpContext http, IAuthManager auth) =>
{
    var form = await http.Request.ReadFormAsync();
    var username = form["username"].ToString();
    var password = form["password"].ToString();

    var user = await auth.ValidateCredentialsAsync(username, password);
    if (user is null)
    {
        return Results.Content("<p>Invalid credentials. <a href=\"/login\">Try again</a></p>", "text/html");
    }

    var credentials = await auth.GetUserCredentialsAsync(user.UserId);
    if (credentials == null)
    {
        return Results.Content("<p>User credentials not found. <a href=\"/login\">Try again</a></p>", "text/html");
    }

    var claims = new List<Claim>
    {
        new Claim(ClaimTypes.Name, user.Username),
        new Claim("UserId", user.UserId.ToString())
    };

    // Add role claims
    foreach (var role in credentials.Roles)
    {
        claims.Add(new Claim(ClaimTypes.Role, role));
    }

    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    var principal = new ClaimsPrincipal(identity);

    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
    return Results.Redirect("/admin");
});

// Registration page
app.MapGet("/register", () =>
{
    var registerHtml = "<!doctype html>\n" +
                      "<html>\n" +
                      "  <head><meta charset=\"utf-8\"><title>Register</title></head>\n" +
                      "  <body>\n" +
                      "    <h1>Register</h1>\n" +
                      "    <form method=\"post\" action=\"/register\">\n" +
                      "      <label>Username: <input name=\"username\" required /></label><br/>\n" +
                      "      <label>Email: <input name=\"email\" type=\"email\" required /></label><br/>\n" +
                      "      <label>Password: <input name=\"password\" type=\"password\" required minlength=\"8\" /></label><br/>\n" +
                      "      <label>Role: <select name=\"role\">\n" +
                      "         <option value=\"User\" selected>User</option>\n" +
                      "         <option value=\"Admin\">Admin</option>\n" +
                      "      </select></label><br/>\n" +
                      "      <button type=\"submit\">Register</button>\n" +
                      "    </form>\n" +
                      "    <p>Already have an account? <a href=\"/login\">Login here</a></p>\n" +
                      "  </body>\n" +
                      "</html>\n";
    return Results.Content(registerHtml, "text/html");
});

// Handle registration submissions
app.MapPost("/register", async (HttpContext http, IAuthManager auth) =>
{
    try
    {
        var form = await http.Request.ReadFormAsync();
        var username = form["username"].ToString();
        var email = form["email"].ToString();
        var password = form["password"].ToString();
        var role = form["role"].ToString();

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
        {
            return Results.Content("<p>All fields are required. <a href=\"/register\">Try again</a></p>", "text/html");
        }

        if (password.Length < 8)
        {
            return Results.Content("<p>Password must be at least 8 characters long. <a href=\"/register\">Try again</a></p>", "text/html");
        }

        var user = await auth.RegisterLocalUserAsync(username, email, password, role);
        if (user is null)
        {
            return Results.Content("<p>Username already exists. <a href=\"/register\">Try again</a></p>", "text/html");
        }

        return Results.Content("<p>Registration successful! <a href=\"/login\">Login here</a></p>", "text/html");
    }
    catch (Exception ex)
    {
        return Results.Content($"<p>Registration failed: {System.Net.WebUtility.HtmlEncode(ex.Message)} <a href=\"/register\">Try again</a></p>", "text/html");
    }
});

// Protected admin dashboard
app.MapGet("/admin", (ClaimsPrincipal user) =>
{
    var name = user.Identity?.Name ?? "unknown";
    var roles = string.Join(", ", user.Claims
        .Where(c => c.Type == ClaimTypes.Role)
        .Select(c => c.Value));

    var adminHtml = "<!doctype html>\n" +
                    "<html>\n" +
                    "  <head><meta charset=\"utf-8\"><title>Admin</title></head>\n" +
                    "  <body>\n" +
                    "    <h1>Admin dashboard</h1>\n" +
                    "    <p>Welcome, " + System.Net.WebUtility.HtmlEncode(name) + "</p>\n" +
                    "    <p>Your roles: " + System.Net.WebUtility.HtmlEncode(roles) + "</p>\n" +
                    "    <p><a href=\"/logout\">Sign out</a></p>\n" +
                    "  </body>\n" +
                    "</html>\n";
    return Results.Content(adminHtml, "text/html");
}).RequireAuthorization("RequireAdminRole");

app.MapGet("/logout", async (HttpContext http) =>
{
    await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/login");
});

// Users endpoints (in-memory) — restricted to Admins only
app.MapGet("/users", async (IUserRepository repo) => Results.Ok(await repo.GetAllAsync()))
   .RequireAuthorization("RequireAdminRole");

app.MapGet("/users/{id:guid}", async (Guid id, IUserRepository repo) =>
{
    var user = await repo.GetAsync(id);
    return user is null ? Results.NotFound() : Results.Ok(user);
}).RequireAuthorization("RequireAdminRole");

app.MapPost("/users", async (CreateUserDto dto, IUserRepository repo) =>
{
    if (string.IsNullOrWhiteSpace(dto.Username) || string.IsNullOrWhiteSpace(dto.Email))
    {
        return Results.BadRequest("Username and Email are required.");
    }

    var role = string.IsNullOrWhiteSpace(dto.Role) ? "User" : dto.Role.Trim();
    if (!string.Equals(role, "Admin", StringComparison.OrdinalIgnoreCase) && !string.Equals(role, "User", StringComparison.OrdinalIgnoreCase))
    {
        return Results.BadRequest("Invalid role. Allowed roles are 'Admin' or 'User'.");
    }

    var roles = string.Equals(role, "Admin", StringComparison.OrdinalIgnoreCase) ? new[] { "Admin", "User" } : new[] { "User" };
    var user = new User(Guid.NewGuid(), dto.Username.Trim(), dto.Email.Trim(), roles);
    var created = await repo.CreateAsync(user);
    return Results.Created($"/users/{created.UserId}", created);
}).RequireAuthorization("RequireAdminRole");

app.MapPut("/users/{id:guid}", async (Guid id, CreateUserDto dto, IUserRepository repo) =>
{
    var existing = await repo.GetAsync(id);
    if (existing is null) return Results.NotFound();

    // Validate and determine roles
    string[] roles = existing.Roles ?? new[] { "User" };
    if (!string.IsNullOrWhiteSpace(dto.Role))
    {
        var desired = dto.Role.Trim();
        if (!string.Equals(desired, "Admin", StringComparison.OrdinalIgnoreCase) && !string.Equals(desired, "User", StringComparison.OrdinalIgnoreCase))
        {
            return Results.BadRequest("Invalid role. Allowed roles are 'Admin' or 'User'.");
        }

        roles = string.Equals(desired, "Admin", StringComparison.OrdinalIgnoreCase) ? new[] { "Admin", "User" } : new[] { "User" };
    }

    var updated = new User(id, dto.Username?.Trim() ?? existing.Username, dto.Email?.Trim() ?? existing.Email, roles);
    var ok = await repo.UpdateAsync(updated);
    return ok ? Results.Ok(updated) : Results.StatusCode(500);
}).RequireAuthorization("RequireAdminRole");

app.MapDelete("/users/{id:guid}", async (Guid id, IUserRepository repo) =>
{
    var ok = await repo.DeleteAsync(id);
    return ok ? Results.NoContent() : Results.NotFound();
}).RequireAuthorization("RequireAdminRole");

// Seed a default admin user for demo purposes
using (var scope = app.Services.CreateScope())
{
    var auth = scope.ServiceProvider.GetRequiredService<IAuthManager>();
    var repo = scope.ServiceProvider.GetRequiredService<IUserRepository>();
    var exists = (await repo.GetAllAsync()).Any(u => u.Username == "admin");
    if (!exists)
    {
        await auth.RegisterLocalUserAsync("admin", "admin@example.com", "Password123$", "Admin");
    }
}

app.Run();
