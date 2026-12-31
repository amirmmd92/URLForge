using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;

namespace URLForge.Security;

public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;
    private readonly bool _isDevelopment;

    public SecurityHeadersMiddleware(RequestDelegate next, IHostEnvironment environment)
    {
        _next = next;
        _isDevelopment = environment.IsDevelopment();
    }

    public async Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;

            headers.Remove("Server");
            headers.Remove("X-Powered-By");

            var csp =
                "default-src 'self'; " +
                "script-src 'self'; " +
                "style-src 'self'; " +
                "img-src 'self' data:; " +
                "font-src 'self'; " +
                "manifest-src 'self'; " +
                "connect-src 'self'; " +
                "form-action 'self'; " +
                "base-uri 'self'; " +
                "frame-ancestors 'none'; " +
                "object-src 'none'";

            if (!_isDevelopment)
            {
                csp += "; upgrade-insecure-requests";
            }

            headers["Content-Security-Policy"] = csp;
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["X-XSS-Protection"] = "0";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";

            // Prevent sensitive authenticated or credential pages from lingering in shared browser caches
            // and instruct search engines not to index private or redirect endpoints.
            var path = context.Request.Path.Value ?? string.Empty;
            if (IsSensitivePath(path))
            {
                headers["Cache-Control"] = "no-store, max-age=0";
                headers["Pragma"] = "no-cache";
                headers["X-Robots-Tag"] = "noindex, nofollow";
            }

            return Task.CompletedTask;
        });

        await _next(context);
    }

    private static bool IsSensitivePath(string path)
    {
        return path.StartsWith("/admin", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/account", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/home/dashboard", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/home/analytics", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/home/apikeys", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/r/", StringComparison.OrdinalIgnoreCase);
    }
}
