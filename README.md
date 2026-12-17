<p align="center">
  <a href="https://ryftenius.com">
    <img src="docs/images/ryftenius-logo.png" alt="Ryftenius" width="88">
  </a>
</p>

<h1 align="center">WESP Observer</h1>

<p align="center">
  Monitor 19 Windows event types from user mode with C++20 and the Windows endpoint security platform.
</p>

<p align="center">
  <a href="#first-callback">First callback</a> ·
  <a href="examples/README.md">EDR examples</a> ·
  <a href="#callback-map">Callback map</a> ·
  <a href="#driver-migration">Driver migration</a> ·
  <a href="#build">Build</a> ·
  <a href="#execution">Execution</a>
</p>

<p align="center">
  <img src="docs/images/WINDOWS_WESP_INIT.png" width="100%" alt="Traditional drivers forward kernel events over custom IPC. WESP delivers matching events through espclient.dll and an I/O completion port.">
</p>

## Situation

On July 19, 2024, a faulty [CrowdStrike Falcon content update](https://www.crowdstrike.com/en-us/blog/falcon-content-update-preliminary-post-incident-report/) crashed Windows systems worldwide. The incident exposed the risk of running security code in kernel mode (Ring 0). One fault can take down the entire host.

[Microsoft's objective](https://blogs.windows.com/windowsexperience/2026/11/17/microsoft-ignite-2026-building-windows-for-the-next-era-of-work/) is to move supported security functions out of vendor drivers and into user mode (Ring 3). This limits the impact of a vendor process crash. Windows retains the shared driver, `wesp.sys`, in Ring 0 to evaluate rules. This observer receives notifications through `espclient.dll` and an I/O completion port (IOCP).

The [rollout announcement](https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform-and-driver-quality/4572663) sets no deadline for retiring vendor callbacks.

## First callback

New to security development? Start with [Watch](include/watch.hpp). A callback is a function the observer calls when a matching record arrives.

```cpp
#include "watch.hpp"
#include <iostream>

void firstWatch(const GUID& client)
{
    wesp::Watch watch;
    watch.onProcessCreate([](const auto& process) {
        if (process.subjectPid.value)
            std::cout << "New PID " << *process.subjectPid.value << '\n';
    });
    watch.run(client);
}
```

- Read `subjectPid` for the new process. `currentPid` identifies the execution context. Neither establishes parentage.
- Add handlers before `run`. Use `(const Context&, const Record&)` when you need the event ID and execution context. See the [five-event example](examples/starter.cpp).
- Keep handlers short. Copy records you retain. Slow handlers can overflow the 1 MiB queue.
- To embed the observer, add `include` to your include path. Compile the `src` implementation files except `main.cpp`. Link `ole32.lib`.

## EDR examples

Build `WespExamples` from the solution. Pick one [detection example](examples/README.md) and collect JSON Lines for triage.

| Policy | Evidence |
| --- | --- |
| [autoruns](examples/autoruns.cpp) | Run or RunOnce value set and delete requests |
| [sensor-access](examples/sensor_access.cpp) | Process handle requests for termination or suspension rights against the observer |
| [protected-file](examples/file_activity.cpp) | Write requests against one exact NT path |
| [images](examples/file_activity.cpp) | Process creation and image loads under a directory, with prior same-path write context |

## Callback map

| Record type | Available methods |
| --- | --- |
| `wesp::Execution` | `onProcessCreate`, `onProcessExit`, `onImageLoad`, `onThreadCreate`, `onThreadStart`, `onThreadExit` |
| `wesp::Registry` | `onRegistryKeyCreate`, `onRegistryKeyOpen`, `onRegistryKeyDelete`, `onRegistryKeyRename`, `onRegistryValueSet`, `onRegistryValueDelete` |
| `wesp::Handle` | `onHandleCreate`, `onHandleDuplicate` |
| `wesp::File` | `onFileCreate`, `onFileOpen`, `onFileRead`, `onFileWrite`, `onFileCleanup` |

Use [Callbacks](include/observer.hpp) for whole families. Use `Watch` for individual events. Filtering inside a handler still consumes queue capacity.

## Driver migration

Migrate one behavior at a time. Identify the required fields, timing and decision before replacing a driver callback.

| Current registration | Verify before cutover |
| --- | --- |
| [Ps routines](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-process-events) | Match the subject PID, thread ID or image path to the right event. |
| [CmRegisterCallbackEx](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-registry-events) | Separate a registry write attempt from a confirmed change. This sample omits value data. |
| [ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-object-handle-events) | Check target type and duplicate source and destination. Requested access does not prove granted access. |
| [Minifilter operations](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-file-object-events) | Check the I/O requestor and requested range. Coverage excludes arbitrary IRPs and file contents. |

For `PsSetLoadImageNotifyRoutine`, start with `onImageLoad`. Compare `subjectPid`, `image` and `imageSize` against driver records. Check missing fields, latency, drops and restart behavior. Retain the driver path until coverage is verified.

## Drawbacks of migration

- **No callback veto.** WESP delivers notifications asynchronously. Returning from `onFileWrite` cannot stop the write. Blocking or modifying an operation requires a [rule](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-rule-management) configured in advance and the right [client and event capabilities](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-event-capabilities).
- **Limited kernel visibility.** WESP exposes [defined events](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-event-shared-types). It provides no interface to intercept arbitrary kernel routines, inspect raw kernel memory or handle every IRP.
- **Incomplete outcome data.** A request can fail after notification. Only some events support [completion notifications](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-overview). This observer requests none.
- **Delayed or lost records.** An object may disappear before a property query. A [full queue](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-event-queue-management) can drop notifications. Capture critical fields at event time.

## Preflight

| Windows 11 client | Minimum documented build |
| --- | --- |
| 25H2 | 26200.9818 |
| 26H2 | 26300.9818 |

1. Check the full build number. Confirm `espclient.dll` and `wesp.sys` are present. Check driver state with `sc.exe query wesp`.
2. For live use, confirm Microsoft Virus Initiative membership, WESP Artifact Signing and Code Integrity recognition of the product EKU. [Enrollment requirements](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-requirements)
3. Verify [type layouts](src/abi.hpp), [rule structures](src/config.hpp) and [function signatures](src/platform.hpp) against `esptypes.h` and `espclient.h`. The public SDK packages checked lacked both headers. This build uses the [published API declarations](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-reference).

## Build

Open [WespObserver.slnx](WespObserver.slnx) in Visual Studio with Desktop development with C++ and an x64 Windows SDK. Or run in Developer PowerShell.

```powershell
msbuild WespObserver.slnx /m:2 /p:Configuration=Debug /p:Platform=x64
msbuild WespObserver.slnx /m:2 /p:Configuration=Release /p:Platform=x64
```

Output goes to `out\x64\<Configuration>\`. Supply `/p:WespIncludeDir=<header-directory>` to require [SDK layout checks](src/layout.cpp). A clean build alone cannot establish compatibility.

## Execution

Use a dedicated client GUID. [Register once](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-clients) at installation. Registration persists. Only one connection per GUID is permitted.

```text
WespObserver register {GUID} "client name" altitude
WespObserver observe {GUID} [ps|registry|object|io|all] [seconds] [count]
```

- The default capture uses `ps` for 10 seconds or 100 notifications, whichever comes first.
- Cap each capture at 300 seconds and 100,000 notifications.
- Read capability masks and active rule count on stderr. Collect records from stdout. Avoid writing logs to monitored files.
- [Session rules and queue](src/session.cpp) expire on disconnect. Client registration remains in place.
