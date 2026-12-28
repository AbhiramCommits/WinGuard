using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using WinGuard.Core.Detection;
using WinGuard.Core.Models;
using WinGuard.Core.Serialization;
using WinGuard.Core.Telemetry;

namespace WinGuard.Eval.Benchmark;

/// <summary>
/// Scores what the agent recorded on a real Windows machine.
///
///   windows &lt;recordings&gt;   turn the recordings into data/windows, then score
///   windows                score data/windows again
/// </summary>
public static class WindowsRecordings
{
    /// <summary>The rules that each test in native/testtarget should set off.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> Expected = new Dictionary<string, string[]>
    {
        ["clean"] = [],
        ["load-near"] = [RuleIds.UnsignedModuleLoaded],
        ["load-far"] = [RuleIds.UnsignedModuleLoaded, RuleIds.InjectedModulePath],
        ["inject"] = [RuleIds.UnsignedModuleLoaded, RuleIds.InjectedModulePath],
        ["patch"] = [RuleIds.PatchedCodeSection],
        ["header"] = [RuleIds.ProcessHollowing],
        ["private"] = [RuleIds.UnbackedExecutableMemory],
        ["rwx"] = [RuleIds.UnbackedExecutableMemory, RuleIds.RwxPrivateRegion],
        ["short"] = [],
        ["brief"] = [RuleIds.UnsignedModuleLoaded, RuleIds.InjectedModulePath],
    };

    private const string TestProcess = "game.exe";

    public static async Task<int> RunAsync(string[] args)
    {
        var data = Path.Combine(RepoPaths.FindRepoRoot(), "data", "windows");
        if (args.Length > 1)
        {
            await ImportAsync(args[1], data).ConfigureAwait(false);
        }

        var report = Score(data);
        await File.WriteAllTextAsync(
            Path.Combine(RepoPaths.ResultsDirectory, "windows.json"),
            report.ToJsonString(WinGuardJson.Indented) + "\n").ConfigureAwait(false);
        Console.WriteLine(report.ToJsonString(WinGuardJson.Indented));
        return 0;
    }

    /// <summary>One snapshot per process, the latest. The tests keep one file per run.</summary>
    public static IReadOnlyList<ProcessSnapshot> LatestPerProcess(IEnumerable<ProcessSnapshot> snapshots)
        => [.. snapshots
            .GroupBy(s => (s.Pid, s.ProcessName))
            .Select(g => g.Last())
            .OrderBy(s => s.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.Pid)];

    /// <summary>Rules that fire on any of the snapshots.</summary>
    public static SortedSet<string> RulesFor(IEnumerable<ProcessSnapshot> snapshots)
    {
        var engine = DetectionEngine.CreateDefault(new DetectionOptions { DedupeWindowSeconds = 0 });
        return new SortedSet<string>(
            snapshots.SelectMany(engine.Evaluate).Select(e => e.RuleId), StringComparer.Ordinal);
    }

    public static JsonObject Score(string data)
    {
        var tests = new JsonObject();
        foreach (var (name, expected) in Expected)
        {
            var runs = Directory.GetFiles(Path.Combine(data, "tests"), $"{name}-*.jsonl").Order().ToList();
            var seen = 0;
            var right = 0;
            var fired = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var snapshots in runs.Select(run => TelemetryJsonl.ReadLines(run).ToList()))
            {
                var rules = RulesFor(snapshots);
                seen += snapshots.Count > 0 ? 1 : 0;
                right += snapshots.Count > 0 && rules.SetEquals(expected) ? 1 : 0;
                fired.UnionWith(rules);
            }

            tests[name] = new JsonObject
            {
                ["runs"] = runs.Count,
                ["processSeen"] = seen,
                ["exactlyTheExpectedRules"] = right,
                ["expected"] = string.Join(' ', expected),
                ["fired"] = string.Join(' ', fired),
            };
        }

        var normal = ReadNormal(data);
        var rulesPerProcess = normal.Select(s => (s.ProcessName, Rules: RulesFor([s]))).ToList();
        var perRule = new JsonObject();
        foreach (var rule in RuleIds.All)
        {
            var hit = rulesPerProcess.Where(p => p.Rules.Contains(rule)).ToList();
            perRule[rule] = new JsonObject
            {
                ["processes"] = hit.Count,
                ["names"] = string.Join(' ', hit.Select(p => p.ProcessName).Distinct(StringComparer.OrdinalIgnoreCase)),
            };
        }

        var modules = normal.SelectMany(s => s.Modules).ToList();
        var report = new JsonObject
        {
            ["tests"] = tests,
            ["normalUse"] = new JsonObject
            {
                ["processes"] = normal.Count,
                ["processesFlagged"] = rulesPerProcess.Count(p => p.Rules.Count > 0),
                ["byRule"] = perRule,
                ["modules"] = modules.Count,
                ["modulesNotSigned"] = modules.Count(m => m.SignatureStatus != SignatureStatus.Signed),
            },
        };

        foreach (var name in new[] { "normal", "service" })
        {
            report[$"{name}Run"] = JsonNode.Parse(File.ReadAllText(Path.Combine(data, $"{name}.json")));
        }

        return report;
    }

    private static async Task ImportAsync(string recordings, string data)
    {
        Directory.CreateDirectory(Path.Combine(data, "tests"));
        string Find(string name) => Directory.GetFiles(recordings, name, SearchOption.AllDirectories).Single();

        var normal = TelemetryJsonl.ReadLines(Find("normal.jsonl")).ToList();
        await WriteAsync(Path.Combine(data, "normal.jsonl.gz"), LatestPerProcess(normal)).ConfigureAwait(false);

        foreach (var name in Expected.Keys)
        {
            foreach (var file in Directory.GetFiles(recordings, $"{name}-*.jsonl", SearchOption.AllDirectories))
            {
                var ours = TelemetryJsonl.ReadLines(file).Where(s => s.ProcessName == TestProcess);
                await WriteAsync(Path.Combine(data, "tests", Path.GetFileName(file)), ours).ConfigureAwait(false);
            }
        }

        var machine = JsonNode.Parse(await File.ReadAllTextAsync(Find("normal.json")).ConfigureAwait(false))!.AsObject();
        machine["snapshots"] = normal.Count;
        await SaveAsync(Path.Combine(data, "normal.json"), machine).ConfigureAwait(false);

        var service = JsonNode.Parse(await File.ReadAllTextAsync(Find("service.json")).ConfigureAwait(false))!.AsObject();
        var watched = TelemetryJsonl.ReadLines(Find("service.jsonl")).ToList();
        service["processesSeen"] = LatestPerProcess(watched).Count;
        service["names"] = string.Join(' ', watched.Select(s => s.ProcessName).Distinct().Order());
        await SaveAsync(Path.Combine(data, "service.json"), service).ConfigureAwait(false);
    }

    private static Task SaveAsync(string path, JsonObject value)
        => File.WriteAllTextAsync(path, value.ToJsonString(WinGuardJson.Indented) + "\n");

    /// <summary>The processes of a normal session. The file is compressed because it is large.</summary>
    public static List<ProcessSnapshot> ReadNormal(string data)
    {
        using var file = File.OpenRead(Path.Combine(data, "normal.jsonl.gz"));
        using var reader = new StreamReader(new GZipStream(file, CompressionMode.Decompress));
        var snapshots = new List<ProcessSnapshot>();
        while (reader.ReadLine() is { } line)
        {
            snapshots.Add(TelemetryJsonl.Deserialize(line));
        }

        return snapshots;
    }

    private static async Task WriteAsync(string path, IEnumerable<ProcessSnapshot> snapshots)
    {
        var text = new StringBuilder();
        foreach (var snapshot in snapshots)
        {
            text.Append(CultureInfo.InvariantCulture, $"{TelemetryJsonl.Serialize(snapshot)}\n");
        }

        await using var file = File.Create(path);
        await using Stream target = path.EndsWith(".gz", StringComparison.Ordinal)
            ? new GZipStream(file, CompressionLevel.SmallestSize)
            : file;
        await target.WriteAsync(Encoding.UTF8.GetBytes(text.ToString())).ConfigureAwait(false);
    }
}
