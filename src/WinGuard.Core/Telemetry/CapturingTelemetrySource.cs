using System.Runtime.CompilerServices;
using System.Text;
using WinGuard.Core.Models;

namespace WinGuard.Core.Telemetry;

/// <summary>Settings for recording what the agent sees.</summary>
public sealed class CaptureOptions
{
    public const string SectionName = "Capture";

    /// <summary>JSONL file to write every snapshot to. Empty turns recording off.</summary>
    public string Path { get; set; } = string.Empty;

    /// <summary>Stop after this many seconds. Zero runs until the agent is stopped.</summary>
    public double Seconds { get; set; }
}

/// <summary>
/// Passes snapshots through and writes a copy to a JSONL file that the evaluation can score.
/// Only executable regions are written, because no rule looks at the others. The host id is
/// replaced, so a recording does not identify the machine.
/// </summary>
public sealed class CapturingTelemetrySource(ITelemetrySource inner, CaptureOptions options) : ITelemetrySource, IDisposable
{
    public HostInfo DescribeHost() => inner.DescribeHost();

    public async IAsyncEnumerable<ProcessSnapshot> StreamAsync([EnumeratorCancellation] CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (options.Seconds > 0)
        {
            limit.CancelAfter(TimeSpan.FromSeconds(options.Seconds));
        }

        await using var writer = new StreamWriter(options.Path, append: false, new UTF8Encoding(false));
        await using var snapshots = inner.StreamAsync(limit.Token).GetAsyncEnumerator(limit.Token);

        while (true)
        {
            try
            {
                if (!await snapshots.MoveNextAsync().ConfigureAwait(false))
                {
                    break;
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                break;
            }

            var snapshot = snapshots.Current;
            var record = snapshot with
            {
                HostId = "recorded-host",
                MemoryRegions = [.. snapshot.MemoryRegions.Where(r => r.IsExecutable)],
            };
            await writer.WriteLineAsync(TelemetryJsonl.Serialize(record)).ConfigureAwait(false);
            await writer.FlushAsync(ct).ConfigureAwait(false);
            yield return snapshot;
        }
    }

    public void Dispose() => (inner as IDisposable)?.Dispose();
}
