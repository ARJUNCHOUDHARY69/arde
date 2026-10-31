namespace CorporateSecurityPortal;

using System;
using System.IO;

/// <summary>
/// Lightweight .env file loader for CorporateSecurityPortal.
/// Loads key-value pairs into Environment variables while strictly preserving backward compatibility.
/// If .env does not exist, appsettings.json and standard ASP.NET configuration are used untouched.
/// </summary>
public static class DotEnvLoader
{
    private static bool _loaded = false;

    public static void Load()
    {
        if (_loaded) return;
        _loaded = true;

        var envFile = FindDotEnv();
        if (envFile == null || !File.Exists(envFile)) return;

        try
        {
            foreach (var line in File.ReadAllLines(envFile))
            {
                var trimmed = line.Trim();
                if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith("#")) continue;

                var eqIndex = trimmed.IndexOf('=');
                if (eqIndex <= 0) continue;

                var key = trimmed.Substring(0, eqIndex).Trim();
                var val = trimmed.Substring(eqIndex + 1).Trim();

                if ((val.StartsWith("\"") && val.EndsWith("\"")) || (val.StartsWith("'") && val.EndsWith("'")))
                {
                    if (val.Length >= 2)
                    {
                        val = val.Substring(1, val.Length - 2);
                    }
                }

                if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(key)))
                {
                    Environment.SetEnvironmentVariable(key, val);
                }
            }
        }
        catch
        {
            // Fail safely: if .env cannot be read, continue with standard appsettings
        }
    }

    private static string? FindDotEnv()
    {
        var current = Directory.GetCurrentDirectory();
        var path = Path.Combine(current, ".env");
        if (File.Exists(path)) return path;

        var parent = Directory.GetParent(current)?.FullName;
        if (parent != null)
        {
            path = Path.Combine(parent, ".env");
            if (File.Exists(path)) return path;
        }

        path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".env");
        if (File.Exists(path)) return path;

        const string defaultPath = @"C:\Users\arjun\OneDrive\Desktop\main work\.env";
        if (File.Exists(defaultPath)) return defaultPath;

        return null;
    }
}
