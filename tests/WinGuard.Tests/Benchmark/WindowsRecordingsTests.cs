using WinGuard.Core.Telemetry;
using WinGuard.Eval;
using WinGuard.Eval.Benchmark;

namespace WinGuard.Tests.Benchmark;

/// <summary>The rules, checked against snapshots recorded on real Windows.</summary>
public sealed class WindowsRecordingsTests
{
    private static readonly string Data = Path.Combine(RepoPaths.FindRepoRoot(), "data", "windows");

    public static TheoryData<string> Tests => [.. WindowsRecordings.Expected.Keys];

    [Theory]
    [MemberData(nameof(Tests))]
    public void EachRecordedTestSetsOffTheRulesItShould(string name)
    {
        var runs = Directory.GetFiles(Path.Combine(Data, "tests"), $"{name}-*.jsonl");

        Assert.Equal(3, runs.Length);
        Assert.All(runs, run =>
        {
            var snapshots = TelemetryJsonl.ReadLines(run).ToList();
            Assert.NotEmpty(snapshots);
            Assert.Equal(WindowsRecordings.Expected[name].Order(), WindowsRecordings.RulesFor(snapshots));
        });
    }

    [Fact]
    public void NormalWindowsProcessesAreNotCalledHollowed()
    {
        var normal = TelemetryJsonl.ReadLines(Path.Combine(Data, "normal.jsonl")).ToList();

        Assert.True(normal.Count > 100);
        Assert.DoesNotContain("R006", WindowsRecordings.RulesFor(normal));
        Assert.All(normal, s => Assert.Equal("recorded-host", s.HostId));
    }
}
