using System.Text.Json;
using WinGuard.Agent.Api;
using WinGuard.Core.Contracts;
using WinGuard.Core.Serialization;

namespace WinGuard.Tests.Agent;

public sealed class EventBatchesTests
{
    private static EventsRequest Batch(int events, int observations) => new()
    {
        HostId = "host",
        Events = [.. Enumerable.Range(0, events).Select(i => new DetectionEventDto { RuleId = "R001", Pid = i })],
        Observations =
        [
            .. Enumerable.Range(0, observations).Select(i => new ProcessObservationDto
            {
                Pid = i,
                Modules = [.. Enumerable.Range(0, 50).Select(m => new ModuleDto { Path = $"C:\\x\\{m}.dll" })],
            }),
        ],
    };

    [Fact]
    public void ASmallBatchStaysWhole()
        => Assert.Single(EventBatches.Split(Batch(3, 1)));

    [Fact]
    public void ALargeBatchIsSplitWithoutLosingAnything()
    {
        const int limit = 40_000;
        var parts = EventBatches.Split(Batch(200, 30), limit).ToList();

        Assert.True(parts.Count > 1);
        Assert.All(parts, p => Assert.True(JsonSerializer.SerializeToUtf8Bytes(p, WinGuardJson.Compact).Length <= limit));
        Assert.All(parts, p => Assert.Equal("host", p.HostId));
        Assert.Equal(Enumerable.Range(0, 200), parts.SelectMany(p => p.Events).Select(e => e.Pid));
        Assert.Equal(Enumerable.Range(0, 30), parts.SelectMany(p => p.Observations).Select(o => o.Pid));
    }

    [Fact]
    public void OneItemIsNeverSplit()
        => Assert.Single(EventBatches.Split(Batch(0, 1), 10));

    [Fact]
    public void OneEventAndOneObservationAreSentApart()
        => Assert.Equal(2, EventBatches.Split(Batch(1, 1), 10).Count());
}
