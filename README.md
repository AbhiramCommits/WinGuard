# WinGuard

I built an agent that watches the processes on a Windows machine for signs of tampering, the way anti-cheat software does.
A C++ collector reads the loaded DLLs, their signatures and the memory of each process, and six rules look for injected DLLs, patched code and hidden code.
Alarms go to an ASP.NET Core API and show up on a small web page.

**Setup:** the real runs were on GitHub's Windows Server 2025 machines (4 CPUs). The generated data was scored on my M3 MacBook Air.

## Results

### On real Windows

I wrote a small signed test program that tampers only with itself, or with a second copy of itself. Each test ran three times with a fresh agent.

| Test | Expected alarms | First version | Now |
| --- | --- | ---: | ---: |
| Do nothing | none | 0 / 3 | 3 / 3 |
| Load an unsigned DLL from its own folder | R001 | 0 / 3 | 3 / 3 |
| Load an unsigned DLL from another folder | R001, R002 | 0 / 3 | 3 / 3 |
| Have that DLL injected from outside | R001, R002 | 0 / 3 | 3 / 3 |
| Change one byte of code in a Windows DLL | R004 | 0 / 3 | 3 / 3 |
| Change the image size in its own header | R006 | 3 / 3 | 3 / 3 |
| Run code from private memory | R003 | 0 / 3 | 3 / 3 |
| The same, with memory that is also writable | R003, R005 | 0 / 3 | 3 / 3 |
| Start and stop within 5 seconds | none, but it must be seen | 0 / 3 | 3 / 3 |
| Load and unload a DLL at once | R001, R002 | 0 / 3 | 3 / 3 |

A run counts only when exactly the expected alarms go off. The first version found every change it looked at, but R006 also went off for every process, so its 3 / 3 on the header test means nothing. It never saw the last two.

Normal use, with a build, Python, Node, PowerShell and Edge running for two minutes:

| | First version | Now |
| --- | ---: | ---: |
| Processes seen | 159 | 148 |
| Processes with at least one alarm | 159 | 30 |
| R002, DLL from an unusual folder | 32 | 6 |
| R003, code in private memory | 28 | 28 |
| R004, changed code | 24 | 12 |
| R006, replaced program | 159 | 0 |
| DLLs reported as not signed | 1,407 of 8,122 | 100 of 7,668 |
| Agent processor time | 115 s | 41 s |
| Agent peak memory | 1,270 MB | 196 MB |
| Requests refused as too large | 42 | 0 |
| Processes seen when installed as a service | 1 of 143 | 128 of 145 |

I count every alarm here as a false one, because nothing was tampering. **About one process in five still sets one off.** Most of these are .NET, Edge and Node, which write code into memory while they run, so R003 and R004 need a list of known programs before anyone could use this.

What I fixed after the first run:
- Windows loads programs at random addresses, and R006 took that for tampering.
- Most Windows DLLs are signed through a catalog and not in the file itself. The collector called them unsigned.
- One look at the whole machine took about two minutes. Signatures and file hashes are now remembered until the file changes.
- Load events were read only after a full sweep, and named the DLL instead of the process. Short-lived processes were missed.
- The API refused batches over 1 MiB, and the agent kept sending them again.
- The installer used the LocalService account, which cannot open any process but its own.

Files: [results/windows.json](results/windows.json), [results/windows-before.json](results/windows-before.json) and the snapshots in [data/windows](data/windows).

### On generated data

2,000 generated snapshots, 300 of them tampered, and 500 clean ones ([results/metrics.md](results/metrics.md)): every one of the 440 planted changes is found, with no false alarms. The generator follows the same definitions as the rules, so this only shows that the rules do what they say. It is now a test for the code and not a measure of accuracy.

## How it works

```
                    ENDPOINT (Windows)                                    SERVER
 ┌───────────────────────────────────────────────┐        ┌─────────────────────────────────────────┐
 │  native/winguard_native  (C++ / Win32 + ETW)  │        │  WinGuard.Api  (ASP.NET Core 8)         │
 │    wg_enumerate_processes                    │        │    SignedPayloadMiddleware  (HMAC-SHA256│
 │    wg_enumerate_modules  (psapi + Authenticode)│       │      + nonce cache + 5-min skew window) │
 │    wg_read_text_section  (ReadProcessMemory)  │        │    CertificateAuthenticationHandler (mTLS│
 │    etw_consumer.cpp      (Kernel-Process)     │        │    DataAnnotations validation, 1 MiB cap│
 │            ▲ P/Invoke                          │        │    RateLimiter, security headers        │
 │            │                                   │        │            │                            │
 │  WinGuard.Agent  (worker service)             │        │            ▼ EF Core                   │
 │    ITelemetrySource ──► DetectionEngine ──►   │  HTTPS │    WinGuardDbContext                   │
 │    ApiClient (signs, retries, spools)  ───────┼───────►│      Hosts / Heartbeats /               │
 │            ▲                                   │        │      Detections / ProcessObservations   │
 │            │ (non-Windows: ReplayTelemetrySource)       │            │                            │
 └───────────────────────────────────────────────┘        │            ▼                            │
                                                          │    SQL Server  (prod)                   │
                                                          │    SQLite      (local / CI / tests)     │
                                                          │            │                            │
                                                          │            ▼                            │
                                                          │    wwwroot: index.html / app.js /       │
                                                          │    styles.css  (vanilla JS console)     │
                                                          └─────────────────────────────────────────┘
```

| Rule | Alarm when |
| --- | --- |
| R001 | a DLL without a valid signature is loaded into a protected process |
| R002 | a DLL comes from outside the Windows, Program Files and program folders |
| R003 | there is code in memory that belongs to no file |
| R004 | the code of a signed DLL in memory differs from the file |
| R005 | a protected process has private memory that can be written and run |
| R006 | the program's header in memory does not match the file |

Each alarm gets a score from 0 to 100. Requests are signed with a key per machine, and old or repeated ones are refused. See the [threat model](docs/THREAT-MODEL.md).

## What was and was not validated

Validated:
- The collector, agent and API together on Windows Server 2025, and the agent as a service.
- Tests and the generated data on Windows and Linux in CI.

Not validated:
- Real malware or cheats, and a real game.
- Windows 11, or a computer that a person uses all day.
- Real process hollowing. The R006 test only changes a number in the header.
- The MSI installer, client certificates and SQL Server.

## How to run

Needs the .NET 8 SDK. The collector also needs CMake and Visual Studio's C++ tools.

```bash
dotnet test
dotnet run --project src/WinGuard.Api          # http://localhost:5199
dotnet run --project src/WinGuard.Agent        # replays the generated data on macOS and Linux
bash scripts/run-e2e.sh                        # both together, or run-e2e.ps1

dotnet run -c Release --project src/WinGuard.Eval -- benchmark   # generated data
dotnet run --project src/WinGuard.Eval -- windows                # recorded Windows data
```

On Windows, build the collector and copy `winguard_native.dll` next to the agent:

```powershell
cmake -S native/winguard_native -B native/out -A x64
cmake --build native/out --config Release
```

`scripts/record-windows.ps1` repeats the whole Windows run. Use it only on a throwaway machine, because it trusts a test certificate and installs the service. On GitHub, start the "record on Windows" workflow.

## Limitations

- It runs without a driver, so an attacker with administrator rights can hide from it.
- For unprotected processes only the first 32 DLLs are checked for changed code.
- A process that ends within half a second can be missed.
- The service needs LocalSystem. The install script takes away all but two privileges; the MSI does not.
- The web page has no login.

## What I learned

- TODO
- TODO
- TODO
