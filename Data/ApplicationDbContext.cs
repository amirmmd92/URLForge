using Microsoft.EntityFrameworkCore;
using URLForge.Models;

namespace URLForge.Data;

public class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    public DbSet<User> Users => Set<User>();
    public DbSet<ShortLink> ShortLinks => Set<ShortLink>();
    public DbSet<ClickAnalytics> ClickAnalytics => Set<ClickAnalytics>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<AppSettings> AppSettings => Set<AppSettings>();
    public DbSet<SecurityAuditLog> SecurityAuditLogs => Set<SecurityAuditLog>();
    public DbSet<EmailOtpCode> EmailOtpCodes => Set<EmailOtpCode>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<User>(entity =>
        {
            entity.HasIndex(u => u.NormalizedUsername).IsUnique();
            entity.HasIndex(u => u.NormalizedEmail).IsUnique();
        });

        modelBuilder.Entity<ShortLink>(entity =>
        {
            entity.HasIndex(s => s.ShortCode).IsUnique();
            entity.HasIndex(s => s.UserId);
            entity.HasIndex(s => new { s.UserId, s.CreatedAt });

            entity.HasOne(s => s.User)
                .WithMany(u => u.ShortLinks)
                .HasForeignKey(s => s.UserId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ClickAnalytics>(entity =>
        {
            entity.HasIndex(c => new { c.ShortLinkId, c.ClickedAt });
            entity.HasIndex(c => new { c.ShortLinkId, c.VisitorHash });

            entity.HasOne(c => c.ShortLink)
                .WithMany(s => s.ClickAnalytics)
                .HasForeignKey(c => c.ShortLinkId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ApiKey>(entity =>
        {
            entity.HasIndex(a => a.KeyPrefix).IsUnique();
            entity.HasIndex(a => a.KeyHash).IsUnique();
            entity.HasIndex(a => a.UserId);

            entity.HasOne(a => a.User)
                .WithMany(u => u.ApiKeys)
                .HasForeignKey(a => a.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AppSettings>(entity =>
        {
            entity.HasIndex(a => a.Key).IsUnique();
        });

        modelBuilder.Entity<SecurityAuditLog>(entity =>
        {
            entity.HasIndex(l => l.CreatedAt);
            entity.HasIndex(l => l.UserId);

            entity.HasOne(l => l.User)
                .WithMany()
                .HasForeignKey(l => l.UserId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<EmailOtpCode>(entity =>
        {
            entity.HasIndex(o => new { o.UserId, o.Purpose, o.CreatedAt });

            entity.HasOne(o => o.User)
                .WithMany()
                .HasForeignKey(o => o.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
