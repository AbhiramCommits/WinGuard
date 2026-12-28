using System.Runtime.Versioning;
using WinGuard.Core.Telemetry;

namespace WinGuard.Agent.Telemetry;

/// <summary>Registers the Windows collector, with a recorder around it when one is configured.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsTelemetry
{
    public static void Register(HostApplicationBuilder builder)
    {
        builder.Services.AddSingleton<Win32EtwTelemetrySource>();

        var capture = builder.Configuration.GetSection(CaptureOptions.SectionName).Get<CaptureOptions>();
        builder.Services.AddSingleton<ITelemetrySource>(services =>
        {
            var source = services.GetRequiredService<Win32EtwTelemetrySource>();
            return string.IsNullOrEmpty(capture?.Path) ? source : new CapturingTelemetrySource(source, capture);
        });
    }
}
