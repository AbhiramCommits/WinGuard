using System.Text.Json;
using WinGuard.Core.Contracts;
using WinGuard.Core.Serialization;

namespace WinGuard.Agent.Api;

/// <summary>
/// Splits a batch into requests that the API accepts. It refuses bodies over 1 MiB, and one
/// busy process can have hundreds of modules.
/// </summary>
public static class EventBatches
{
    public const int MaxBytes = 900 * 1024;

    public static IEnumerable<EventsRequest> Split(EventsRequest batch, int maxBytes = MaxBytes)
    {
        var parts = batch.Events.Count + batch.Observations.Count;
        if (parts <= 1 || JsonSerializer.SerializeToUtf8Bytes(batch, WinGuardJson.Compact).Length <= maxBytes)
        {
            return [batch];
        }

        var events = batch.Events.Count / 2;
        var observations = batch.Observations.Count / 2;
        if (events + observations == 0)
        {
            events = batch.Events.Count; // one of each: send them apart
        }

        var first = new EventsRequest
        {
            HostId = batch.HostId,
            Events = batch.Events[..events],
            Observations = batch.Observations[..observations],
        };
        var second = new EventsRequest
        {
            HostId = batch.HostId,
            Events = batch.Events[events..],
            Observations = batch.Observations[observations..],
        };
        return Split(first, maxBytes).Concat(Split(second, maxBytes));
    }
}
