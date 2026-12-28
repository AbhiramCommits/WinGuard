using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Options;
using Microsoft.Win32;
using WinGuard.Core;
using WinGuard.Core.Detection;
using WinGuard.Core.Models;
using WinGuard.Core.Telemetry;

namespace WinGuard.Agent.Telemetry;

/// <summary>
/// The real Win32/ETW telemetry source.
/// </summary>
/// <remarks>
/// <para>
/// Combines a periodic full sweep (Toolhelp process list, psapi module list,
/// <c>VirtualQueryEx</c> memory walk, Authenticode verification, in-memory .text
/// hashing) with an event-driven ETW subscription to
/// <c>Microsoft-Windows-Kernel-Process</c> image-load events so short-lived
/// injections are not missed between sweeps.
/// </para>
/// <para>
/// Constructible on Windows only. Off Windows the agent registers
/// <see cref="ReplayTelemetrySource"/> instead, which is what allows the rest of
/// the system to be built, tested and benchmarked on macOS and Linux.
/// </para>
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class Win32EtwTelemetrySource : ITelemetrySource, IDisposable
{
    private static readonly TimeSpan LoadSettleTime = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan LoadSnapshotInterval = TimeSpan.FromSeconds(1);

    private readonly Win32TelemetryOptions _options;
    private readonly ILogger<Win32EtwTelemetrySource> _logger;
    private readonly ConcurrentQueue<NativeCollector.ImageLoadEvent> _imageLoads = new();
    private readonly NativeCollector.ImageLoadCallback _imageLoadCallback;
    private readonly EtwSessionHandle? _etwSession;
    private readonly HashSet<string> _protectedNames;
    private readonly ConcurrentDictionary<string, string?> _diskHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<uint, PendingLoads> _pending = [];
    private readonly Dictionary<uint, DateTimeOffset> _lastLoadSnapshot = [];
    private readonly byte[] _textBuffer;
    private HostInfo? _host;
    private bool _disposed;

    public Win32EtwTelemetrySource(
        IOptions<Win32TelemetryOptions> options,
        IOptions<DetectionOptions> detection,
        ILogger<Win32EtwTelemetrySource> logger)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Win32EtwTelemetrySource requires Windows. Use ReplayTelemetrySource elsewhere.");
        }

        _options = options.Value;
        _logger = logger;
        _imageLoadCallback = OnImageLoad;
        _protectedNames = new HashSet<string>(detection.Value.ProtectedProcessNames, StringComparer.OrdinalIgnoreCase);
        _textBuffer = new byte[_options.MaxTextSectionBytes];

        var abi = NativeCollector.wg_native_abi_version();
        if (abi != CoreInfo.NativeAbiVersion)
        {
            throw new InvalidOperationException(
                $"winguard_native.dll reports ABI version {abi}; the agent expects {CoreInfo.NativeAbiVersion}.");
        }

        if (NativeCollector.wg_enable_debug_privilege() != NativeCollector.Ok)
        {
            _logger.LogWarning("The debug privilege is missing: processes of other accounts cannot be inspected.");
        }

        if (_options.EnableEtw)
        {
            var rc = NativeCollector.wg_etw_start(_options.EtwSessionName, _imageLoadCallback, out var handle);
            if (rc == NativeCollector.Ok)
            {
                _etwSession = new EtwSessionHandle(handle);
                _logger.LogInformation(
                    "Started ETW session {Session} for Microsoft-Windows-Kernel-Process image loads.",
                    _options.EtwSessionName);
            }
            else
            {
                _logger.LogWarning(
                    "Could not start ETW session {Session} (status {Status}); falling back to periodic sweeps only.",
                    _options.EtwSessionName,
                    rc);
            }
        }
    }

    public HostInfo DescribeHost()
    {
        return _host ??= new HostInfo
        {
            HostId = ReadMachineGuid() ?? Environment.MachineName,
            Hostname = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            Architecture = RuntimeInformation.ProcessArchitecture.ToString(),
            AgentVersion = CoreInfo.AgentVersion,
            Domain = Environment.UserDomainName,
            UserName = Environment.UserName,
            CollectedAtUtc = DateTimeOffset.UtcNow,
        };
    }

    public async IAsyncEnumerable<ProcessSnapshot> StreamAsync(
        [EnumeratorCancellation] CancellationToken ct)
    {
        var hostId = DescribeHost().HostId;

        while (!ct.IsCancellationRequested)
        {
            var nextSweep = DateTimeOffset.UtcNow + _options.PollInterval;

            foreach (var process in TryEnumerateProcesses())
            {
                ct.ThrowIfCancellationRequested();
                if (!ShouldCollect(process.ProcessName))
                {
                    continue;
                }

                if (CollectSnapshot(hostId, process) is { } snapshot)
                {
                    yield return snapshot;
                }

                foreach (var loaded in SnapshotsForImageLoads(hostId))
                {
                    yield return loaded;
                }
            }

            while (DateTimeOffset.UtcNow < nextSweep)
            {
                foreach (var loaded in SnapshotsForImageLoads(hostId))
                {
                    yield return loaded;
                }

                await Task.Delay(LoadSettleTime / 2, ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Snapshots of processes that loaded something since they were last looked at. Loads are
    /// gathered for a moment first, because a starting process loads dozens of DLLs at once.
    /// </summary>
    private IEnumerable<ProcessSnapshot> SnapshotsForImageLoads(string hostId)
    {
        while (_imageLoads.TryDequeue(out var load))
        {
            if (!_pending.TryGetValue(load.Pid, out var loads))
            {
                _pending[load.Pid] = loads = new PendingLoads(DateTimeOffset.UtcNow);
            }

            loads.Images.Add(load);
        }

        var now = DateTimeOffset.UtcNow;
        foreach (var pid in _pending.Keys.ToList())
        {
            var loads = _pending[pid];
            if (now - loads.Since < LoadSettleTime
                || (_lastLoadSnapshot.TryGetValue(pid, out var last) && now - last < LoadSnapshotInterval))
            {
                continue;
            }

            _pending.Remove(pid);

            var path = NativeCollector.ProcessPath(pid);
            var name = Path.GetFileName(path);
            if (string.IsNullOrEmpty(name) || !ShouldCollect(name))
            {
                continue;
            }

            _lastLoadSnapshot[pid] = now;
            var process = new NativeCollector.ProcessInfo { Pid = pid, ImagePath = path!, ProcessName = name };
            if (CollectSnapshot(hostId, process) is { } snapshot)
            {
                yield return WithUnloadedModules(snapshot, loads.Images);
            }
        }

        foreach (var old in _lastLoadSnapshot.Where(e => now - e.Value > LoadSnapshotInterval).Select(e => e.Key).ToList())
        {
            _lastLoadSnapshot.Remove(old);
        }
    }

    /// <summary>Adds the images that ETW reported but that are no longer in the module list.</summary>
    private static ProcessSnapshot WithUnloadedModules(
        ProcessSnapshot snapshot, IEnumerable<NativeCollector.ImageLoadEvent> loads)
    {
        var present = snapshot.Modules.Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var gone = new List<ModuleRecord>();
        foreach (var load in loads)
        {
            var name = Path.GetFileName(load.ImagePath);
            if (string.IsNullOrEmpty(name) || !present.Add(name))
            {
                continue;
            }

            var (status, signer) = NativeCollector.VerifyFile(load.ImagePath);
            gone.Add(new ModuleRecord
            {
                Path = load.ImagePath,
                Name = name,
                BaseAddress = load.ImageBase,
                Size = (long)load.ImageSize,
                SignatureStatus = (SignatureStatus)status,
                SignerName = signer,
                IsBackedByFile = true,
                MemoryProtection = "UNLOADED",
            });
        }

        return gone.Count == 0 ? snapshot : snapshot with { Modules = [.. snapshot.Modules, .. gone] };
    }

    /// <summary>Hash of the .text section on disk, kept until the file changes.</summary>
    private string? DiskHash(string path)
    {
        try
        {
            var file = new FileInfo(path);
            var key = $"{path}|{file.LastWriteTimeUtc.Ticks}|{file.Length}";
            return _diskHashes.GetOrAdd(key, _ => PeImageReader.HashOnDiskTextSection(path, _textBuffer.Length));
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private ProcessSnapshot? CollectSnapshot(string hostId, NativeCollector.ProcessInfo process)
    {
        try
        {
            var pid = (int)process.Pid;
            var modules = NativeCollector.EnumerateModules(pid);
            if (modules.Length == 0)
            {
                return null;
            }

            var records = new List<ModuleRecord>(modules.Length);
            var hashed = 0;
            var maxHashed = _protectedNames.Contains(process.ProcessName ?? string.Empty)
                ? int.MaxValue
                : _options.MaxHashedModulesPerProcess;
            ulong imageBase = 0;
            ulong pebSize = 0;

            for (var i = 0; i < modules.Length; i++)
            {
                var module = modules[i];

                string? onDiskHash = null;
                string? inMemoryHash = null;

                if (hashed < maxHashed && !string.IsNullOrEmpty(module.Path))
                {
                    onDiskHash = DiskHash(module.Path);
                    var length = NativeCollector.ReadTextSection(pid, module.BaseAddress, _textBuffer);
                    if (length > 0)
                    {
                        inMemoryHash = PeImageReader.Sha256Hex(_textBuffer.AsSpan(0, length));
                    }

                    hashed++;
                }

                if (i == 0)
                {
                    imageBase = module.BaseAddress;
                    pebSize = module.Size;
                }

                records.Add(new ModuleRecord
                {
                    Path = module.Path,
                    Name = module.ModuleName,
                    BaseAddress = module.BaseAddress,
                    Size = (long)module.Size,
                    SignatureStatus = (SignatureStatus)module.SignatureStatus,
                    SignerName = module.SignerName,
                    OnDiskSha256 = onDiskHash ?? string.Empty,
                    InMemoryTextSha256 = inMemoryHash ?? string.Empty,
                    IsBackedByFile = (module.Flags & 1) != 0,
                    MemoryProtection = "PAGE_EXECUTE_READ",
                });
            }

            var regions = new List<MemoryRegionRecord>();
            foreach (var region in NativeCollector.EnumerateRegions(pid))
            {
                regions.Add(new MemoryRegionRecord
                {
                    BaseAddress = region.BaseAddress,
                    Size = (long)region.Size,
                    Protection = ProtectionName(region.Protection),
                    RegionType = RegionTypeName(region.RegionType),
                    IsExecutable = IsExecutable(region.Protection),
                    IsWritable = IsWritable(region.Protection),
                    IsBackedByFile = region.HasBackingFile,
                    BackingFile = string.IsNullOrEmpty(region.BackingFile) ? null : region.BackingFile,
                });
            }

            // The header of the image in memory should match the file it was loaded from.
            if (PeImageReader.TryParse(
                    NativeCollector.ReadMemory(pid, imageBase, PeImageReader.HeaderProbeSize), out var mapped))
            {
                pebSize = mapped!.SizeOfImage;
            }

            var isRelocatable = false;
            var onDiskImageBase = imageBase;
            var onDiskImageSize = pebSize;
            var primaryPath = records[0].Path;
            if (!string.IsNullOrEmpty(primaryPath))
            {
                var onDisk = PeImageReader.TryParse(
                    ReadHeaderProbe(primaryPath),
                    out var headers);

                if (onDisk && headers is not null)
                {
                    onDiskImageBase = headers.ImageBase;
                    onDiskImageSize = headers.SizeOfImage;
                    isRelocatable = headers.IsRelocatable;
                }
            }

            return new ProcessSnapshot
            {
                HostId = hostId,
                Pid = pid,
                ProcessName = string.IsNullOrEmpty(process.ProcessName)
                    ? Path.GetFileName(process.ImagePath)
                    : process.ProcessName,
                ImagePath = process.ImagePath,
                ParentPid = (int)process.ParentPid,
                CommandLine = string.Empty,
                UserName = Environment.UserName,
                ImageBaseAddress = imageBase,
                PebImageSize = pebSize,
                OnDiskImageBase = onDiskImageBase,
                OnDiskImageSize = onDiskImageSize,
                IsRelocatable = isRelocatable,
                IsProtected = false,
                IsWow64 = false,
                StartedAtUtc = DateTimeOffset.UtcNow,
                ObservedAtUtc = DateTimeOffset.UtcNow,
                Modules = records,
                MemoryRegions = regions,
            };
        }
        catch (Win32Exception ex)
        {
            _logger.LogDebug(ex, "Skipped process {Pid}: {Message}", process.Pid, ex.Message);
            return null;
        }
        catch (UnauthorizedAccessException ex)
        {
            _logger.LogDebug(ex, "Skipped protected process {Pid}.", process.Pid);
            return null;
        }
    }

    private NativeCollector.ProcessInfo[] TryEnumerateProcesses()
    {
        try
        {
            return NativeCollector.EnumerateProcesses();
        }
        catch (Win32Exception ex)
        {
            _logger.LogWarning(ex, "Process enumeration failed: {Message}", ex.Message);
            return [];
        }
    }

    private bool ShouldCollect(string processName)
    {
        if (_options.TargetProcessNames.Length == 0 || string.IsNullOrEmpty(processName))
        {
            return true;
        }

        return _options.TargetProcessNames.Contains(processName, StringComparer.OrdinalIgnoreCase);
    }

    private void OnImageLoad(IntPtr imageLoadEvent)
    {
        try
        {
            var managed = Marshal.PtrToStructure<NativeCollector.ImageLoadEvent>(imageLoadEvent);
            if (managed.Pid != 0)
            {
                _imageLoads.Enqueue(managed);
            }
        }
        catch (ArgumentException)
        {
            // Struct could not be decoded; ignore the event rather than fault the session.
        }
    }

    private static byte[] ReadHeaderProbe(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[PeImageReader.HeaderProbeSize];
            var read = stream.Read(buffer, 0, buffer.Length);
            return read == buffer.Length ? buffer : buffer[..read];
        }
        catch (IOException)
        {
            return [];
        }
        catch (UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static string? ReadMachineGuid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        return key?.GetValue("MachineGuid") as string;
    }

    private static bool IsExecutable(uint protection)
        => (protection & 0xFF) is 0x10 or 0x20 or 0x40 or 0x80;

    private static bool IsWritable(uint protection)
        => (protection & 0xFF) is 0x04 or 0x08 or 0x40 or 0x80;

    private static string ProtectionName(uint protection) => (protection & 0xFF) switch
    {
        0x01 => "PAGE_NOACCESS",
        0x02 => "PAGE_READONLY",
        0x04 => "PAGE_READWRITE",
        0x08 => "PAGE_WRITECOPY",
        0x10 => "PAGE_EXECUTE",
        0x20 => "PAGE_EXECUTE_READ",
        0x40 => "PAGE_EXECUTE_READWRITE",
        0x80 => "PAGE_EXECUTE_WRITECOPY",
        _ => "PAGE_UNKNOWN",
    };

    private static string RegionTypeName(uint regionType) => regionType switch
    {
        0x1000000 => "MEM_IMAGE",
        0x40000 => "MEM_MAPPED",
        0x20000 => "MEM_PRIVATE",
        0x1000 => "MEM_COMMIT",
        _ => "MEM_UNKNOWN",
    };

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _etwSession?.Dispose();
    }
}

/// <summary>Images that one process loaded and that have not been looked at yet.</summary>
[SupportedOSPlatform("windows")]
internal sealed class PendingLoads(DateTimeOffset since)
{
    public DateTimeOffset Since { get; } = since;

    public List<NativeCollector.ImageLoadEvent> Images { get; } = [];
}

/// <summary>Owns the native ETW session handle and stops/cleans it up on release.</summary>
[SupportedOSPlatform("windows")]
internal sealed class EtwSessionHandle : SafeHandle
{
    public EtwSessionHandle()
        : base(IntPtr.Zero, ownsHandle: true)
    {
    }

    public EtwSessionHandle(ulong handle)
        : base(unchecked((IntPtr)(long)handle), ownsHandle: true)
    {
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
        => NativeCollector.wg_etw_stop(unchecked((ulong)handle.ToInt64())) == NativeCollector.Ok;
}
