# EDR examples

Build [WespExamples.vcxproj](WespExamples.vcxproj) or the [solution](../WespObserver.slnx). The [starter](starter.cpp) shows basic subscriptions. These four policies select records for analyst review.

## Select one policy

From the repository root in Developer PowerShell, replace the GUID and NT paths with your own. The device names below are illustrative.

```powershell
msbuild WespObserver.slnx /m:2 /p:Configuration=Release /p:Platform=x64
$exe = '.\out\x64\Release\WespExamples.exe'
$client = '{YOUR-REGISTERED-GUID}'

& $exe $client autoruns
& $exe $client sensor-access
& $exe $client protected-file '\Device\HarddiskVolume3\ProgramData\Contoso\policy.json'
& $exe $client images '\Device\HarddiskVolume3\Users\Analyst\Downloads'
```

Run one command per capture. Copy the normalized NT spelling from the observer. File comparisons are case-sensitive. Omit the trailing slash. Drive letters and wildcards are rejected.

### 1. Review automatic startup changes

[autoruns.cpp](autoruns.cpp) selects value set and delete requests at the machine and user Run and RunOnce keys. It accepts the Wow6432Node path and ignores similarly named keys and descendants.

Check the current PID, key and value name against approved installation activity. An updater can produce the same signal. Confirm the final registry state separately. These events do not provide the value data or prove execution at logon.

### 2. Review access to the sensor

[sensor_access.cpp](sensor_access.cpp) selects non-kernel process handle requests targeting the running example itself. Either the original or desired mask must include termination or suspension rights. For duplicates, check the destination PID independently of the caller. Transfers back to the sensor are excluded.

Compare the request with approved management activity. Preserve both masks. Neither establishes granted rights or termination.

### 3. Monitor a protected configuration file

[file_activity.cpp](file_activity.cpp) selects nonzero write requests to one exact path. Review the requestor PID, kernel request flag, offset and byte count. The current PID can differ from the I/O requestor.

Check the file against a known baseline. A request may fail. Replacement by rename, path aliases and other streams can escape an exact-path policy.

### 4. Link a write request to an image event

[file_activity.cpp](file_activity.cpp) records process creation and image loads below a selected directory. It looks back through at most 128 observed writes for the latest earlier event with the same path. Entries expire after 15 seconds of local receipt time.

Inspect `prior_same_path_write` for the earlier event ID, requestor PID, requested bytes and receipt gap. The subject PID belongs to the later event. A missing match produces `null`. A match warrants checking file identity, hash and signer. A path can refer to different files over time.

## Evidence and limits

- [main.cpp](main.cpp) requires monitor capability for every selected event. Missing capability aborts setup before rule activation. The normal observer keeps its existing skip behavior.
- Stop after 30 seconds or 10,000 delivered notifications, including those filtered out by the handlers. High-volume I/O can exhaust that budget quickly.
- [report.cpp](report.cpp) writes up to 128 findings to stdout as JSON Lines after disconnect. This keeps output I/O out of the callback. Diagnostics go to stderr. Treat paths and registry names as sensitive.
- `received_utc` is local capture time in UTC. Use the WESP event ID for ordering. Missing optional fields appear as `null`. PID reuse limits attribution.
- Exit **0** indicates no local omissions were counted. Exit **1** indicates an argument, session or output failure. Treat any emitted records as partial. Exit **2** indicates skipped classification, report overflow or early write-history eviction. None of these codes measures upstream queue loss.

The compiler checks key boundaries, access masks, path boundaries and event ordering with `static_assert`.
