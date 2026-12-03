using System;
using System.Collections.Generic;

namespace Aplikacja_Cyber.Models
{
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; } = string.Empty;
        public string PasswordHash { get; set; } = string.Empty;
        public bool IsBlocked { get; set; } = false;
        public bool MustChangePassword { get; set; } = true;
        public DateTime PasswordCreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? OneTimePasswordExpiresAt { get; set; }
        public bool IsOneTimePasswordActive { get; set; } = false;

        public int RoleId { get; set; }
        public Role Role { get; set; } = null!;

        public List<PasswordHistory> PasswordHistories { get; set; } = new();

        public int FailedLoginAttempts { get; set; } = 0;
        public DateTime? LockoutEndUtc { get; set; }

        public bool IsCanaryAccount { get; set; } = false;
    }

    public class Role
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public List<RolePermission> RolePermissions { get; set; } = new();
        public List<User> Users { get; set; } = new();
    }

    public class Permission
    {
        public int Id { get; set; }
        public string Code { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public List<RolePermission> RolePermissions { get; set; } = new();
    }

    public class RolePermission
    {
        public int RoleId { get; set; }
        public Role Role { get; set; } = null!;
        public int PermissionId { get; set; }
        public Permission Permission { get; set; } = null!;
    }

    public class PasswordHistory
    {
        public int Id { get; set; }
        public int UserId { get; set; }
        public User User { get; set; } = null!;
        public string PasswordHash { get; set; } = string.Empty;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }

    public class SecuritySettings
    {
        public int Id { get; set; } = 1;
        public bool EnforceCustomPolicy { get; set; } = true;
        public int PasswordExpirationDays { get; set; } = 90;
        public int SessionIdleTimeoutMinutes { get; set; } = 15;
        public int MaxFailedLoginAttempts { get; set; } = 5;
    }

    public class CanaryAlert
    {
        public int Id { get; set; }
        public string TokenType { get; set; } = string.Empty;
        public string TokenIdentifier { get; set; } = string.Empty;
        public string AttackerIp { get; set; } = string.Empty;
        public string UserAgent { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;
        public DateTime TriggeredAtUtc { get; set; } = DateTime.UtcNow;
    }

    public class AuditLog
    {
        public int Id { get; set; }
        public string Username { get; set; } = string.Empty;
        public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
        public string IpAddress { get; set; } = string.Empty;
        public string Action { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public bool IsSuccess { get; set; }
    }

    public class AuditLogHash
    {
        public int Id { get; set; }
        public int AuditLogId { get; set; }
        public string Sha512Hash { get; set; } = string.Empty; 
    }
}
