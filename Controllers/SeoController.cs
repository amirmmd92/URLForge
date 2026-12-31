using System.Text;
using System.Xml;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using URLForge.Security;

namespace URLForge.Controllers;

[AllowAnonymous]
public class SeoController : Controller
{
    private readonly IConfiguration _configuration;

    public SeoController(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    [HttpGet("/robots.txt")]
    [ResponseCache(Duration = 3600, Location = ResponseCacheLocation.Any)]
    public IActionResult Robots()
    {
        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var content = new StringBuilder()
            .AppendLine("User-agent: *")
            .AppendLine("Allow: /")
            .AppendLine("Disallow: /r/")
            .AppendLine("Disallow: /api/")
            .AppendLine("Disallow: /admin")
            .AppendLine("Disallow: /Home/Dashboard")
            .AppendLine("Disallow: /Home/Analytics")
            .AppendLine("Disallow: /Home/ApiKeys")
            .AppendLine("Disallow: /Account/")
            .AppendLine()
            .AppendLine($"Sitemap: {baseUrl}/sitemap.xml")
            .ToString();

        return Content(content, "text/plain; charset=utf-8");
    }

    [HttpGet("/sitemap.xml")]
    [ResponseCache(Duration = 3600, Location = ResponseCacheLocation.Any)]
    public IActionResult Sitemap()
    {
        var baseUrl = UrlSafetyValidator.ResolveSafeBaseUrl(_configuration, HttpContext.Request);
        var lastMod = DateTime.UtcNow.ToString("yyyy-MM-dd");

        var settings = new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            Indent = true
        };

        using var stream = new MemoryStream();
        using (var writer = XmlWriter.Create(stream, settings))
        {
            writer.WriteStartDocument();
            writer.WriteStartElement("urlset", "http://www.sitemaps.org/schemas/sitemap/0.9");

            WriteUrlEntry(writer, $"{baseUrl}/", lastMod, "weekly", "1.0");

            writer.WriteEndElement();
            writer.WriteEndDocument();
        }

        return File(stream.ToArray(), "application/xml; charset=utf-8");
    }

    private static void WriteUrlEntry(XmlWriter writer, string loc, string lastMod, string changeFreq, string priority)
    {
        writer.WriteStartElement("url");
        writer.WriteElementString("loc", loc);
        writer.WriteElementString("lastmod", lastMod);
        writer.WriteElementString("changefreq", changeFreq);
        writer.WriteElementString("priority", priority);
        writer.WriteEndElement();
    }
}
