# GPA Kusto queries

<!-- cspell:ignore countif sumif todatetime toint tolong isnotempty -->

## Catalog maintenance

This is the single current catalog of GPA monitoring queries. Keep it up to date
with important code and telemetry changes; do not rename or copy it per release.
Each Git release tag preserves the catalog committed at its target commit.
Uncommitted changes and later edits are not part of that snapshot; use the
catalog from the matching tag when investigating an older build.

- Set `TargetAgentVersion` below to the three-part GPA version prefix
  for the version family being investigated.
- Source baseline inspected: `13f985f5655d8b1d66c8568c9b46d9da887e29a0`;
  entries also describe the associated source changes in this revision.
- Validation: source-checked templates; **not executed against Kusto**.
  Destination table names below are user-provided; backend field mappings,
  scope, and query cost still require operator validation.

## Change coverage

| Change / intention | Monitoring entries | Availability / scope |
|---|---|---|
| Bound descriptor consumption and recover from accept failures without changing authorization/fallback | Q02-Q08 | Implemented at the source baseline; not evidence of deployment |
| Establish agent-version observation and general diagnostic baselines | Q00, Q01, Q05, Q10 | Existing telemetry contracts; validate backend field mapping |
| Investigate Linux process memory alongside connection pressure | Q09 | Existing TRACE signal; normally unavailable in Kusto with shipped Info event filtering |
| Reject overloaded connections promptly; keep blocking identity work off listener runtimes; preserve draining initialization, vectored I/O, and nested timeout causes | Q06, Q11 | Q11 reports rejected-admission deltas; no dedicated identity-worker gauge or event exists |
| Live active TCP/socket counts and admission utilization | G1-G3 below | Not implemented; no working query exists yet |

## Telemetry events and Kusto tables

These destination mappings were supplied by the repository user. The
[TelemetryEvent enum](../proxy_agent_shared/src/telemetry/telemetry_event.rs)
defines the producer variants; it does not configure backend table routing.

| Telemetry event variant | Kusto destination table | Catalog usage |
|---|---|---|
| `GenericLogsEvent` | `GuestAgentGenericLogs` | Generic-log adapter and diagnostics |
| `ExtensionEvent` | `GuestAgentExtensionEvents` | Status adapter and agent-status observations |
| `PerfCounterEvent` | `GuestAgentPerformanceCounterEvents` | Destination reference; no performance-counter query defined here yet |

The performance-counter destination alone does not establish that active TCP,
socket, admission, or descriptor counters are emitted. G1-G3 still apply.

## Scope, adapters, and interpretation

Use an approved cluster/database and deployment scope. Do not copy credentials,
customer payloads, or unrestricted production output into this catalog.
Every query below needs the **parameters** block and the indicated **adapter**
in the same Kusto request. Q00 needs both adapters. Other queries are independent
of each other. The adapters use the supplied destination table names above.

The adapters assume producer wire-field names survive ingestion; map them
explicitly if your table differs. The adapters use the supplied backend
`TIMESTAMP` column; verify its time semantics before interpreting the window.
Apply approved
subscription/tenant/deployment restrictions at each source, before parsing.
Do not add an optional filter that silently broadens scope when unset.

| Normalized field | Generic-log adapter | Status adapter |
|---|---|---|
| `EventTime` | `Context2`: producer event timestamp | `OpcodeName`: status-event timestamp |
| `VM` / `ProcessId` | `VMId` / `EventPid` | `VMId` / `EventPid` |
| `ServiceVersion` | `GAVersion` for this service's generic producer | Parsed `Message.version`, **not** outer `GAVersion` |
| `Text` / `Status` | `Context1` / not applicable | Not applicable / parsed `Message` JSON |

`ConnectionLogger` prefixes `Context1` with `HTTP-ID[TCP-ID] - `.
Diagnostic filters use `contains`, not `startswith`, so both prefixed and
unprefixed messages match. `Text` retains the IDs, and field extraction searches
the entire message rather than assuming it begins with the diagnostic.

The service generic producer currently uses `ExecutionMode=ProxyAgent`,
`EventName=MicrosoftAzureGuestProxyAgent`, and its executable version as
`GAVersion`. This is not a universal rule for extension telemetry. Status
`Message` is the serialized `ProxyAgentStatus` object, not the outer aggregate
object; therefore its JSON path starts at `proxyListenerStatus`, not
`proxyAgentStatus.proxyListenerStatus`.

Producer contracts:
[event conversion](../proxy_agent_shared/src/telemetry/telemetry_event.rs),
[service producer configuration](../proxy_agent/src/provision.rs),
[status producer](../proxy_agent/src/proxy_agent_status.rs), and
[status schema](../proxy_agent_shared/src/proxy_agent_aggregate_status.rs).

### Parameters

```kusto
let TargetAgentVersion = "REPLACE_WITH_THREE_PART_VERSION";
let WindowEnd = now();
let WindowStart = WindowEnd - 1d;
let FreshnessLimit = 30m;
```

`TargetAgentVersion` selects a version family: Linux uses three-part Rust
versions, while Windows file versions have a fourth component. Both predicates
append a dot before `startswith` comparison, so target `1.0.3` matches `1.0.3`
and `1.0.3.0`, but not `1.0.30`. The fourth component is intentionally included
in the family; the predicate enforces a component boundary, not numeric syntax.
Run separately for each three-part family when investigating several versions.
Do not infer the executable version from a Git tag.
If different builds reuse the same executable version, telemetry cannot identify
their Git tags uniquely; use approved deployment/time scope and record that
limitation rather than claiming exact tag attribution.
`FreshnessLimit` is an operator-adjustable investigation threshold, not an
approved alert threshold or a service guarantee.

### Generic-log adapter

```kusto
let GenericSamples =
    GuestAgentGenericLogs
    | where TIMESTAMP between (WindowStart .. WindowEnd)
    // Add the approved deployment scope here before parsing.
    | where ExecutionMode == "ProxyAgent"
        and EventName == "MicrosoftAzureGuestProxyAgent"
    | project EventTime = todatetime(Context2),
        VM = tostring(VMId), ProcessId = tostring(EventPid),
        ServiceVersion = tostring(GAVersion), Text = tostring(Context1),
        Level = tolower(tostring(CapabilityUsed)), Task = tostring(TaskName);
let TargetLogs =
    GenericSamples
    | where strcat(ServiceVersion, ".") startswith strcat(TargetAgentVersion, ".");
let AcceptReports =
    TargetLogs
    | where Text contains "Failed to accept connection:"
    | extend ListenerPort = toint(extract(@"port=(\d+)", 1, Text)),
        FailureClass = extract(@"class=([^,]+)", 1, Text),
        StreakFailures = tolong(extract(@"failures=(\d+)", 1, Text)),
        Suppressed = tolong(extract(@"suppressed=(\d+)", 1, Text)),
        DurationMs = tolong(extract(@"duration_ms=(\d+)", 1, Text)),
        RetryMs = tolong(extract(@"retry_ms=(\d+)", 1, Text));
```

### Status adapter

```kusto
let StatusSamples =
    GuestAgentExtensionEvents
    | where TIMESTAMP between (WindowStart .. WindowEnd)
    // Add the approved deployment scope here before parsing.
    | where ExecutionMode == "ProxyAgent"
        and Operation == "report_proxy_agent_status"
    | project EventTime = todatetime(OpcodeName),
        VM = tostring(VMId), ProcessId = tostring(EventPid),
        Status = parse_json(Message)
    | extend ServiceVersion = tostring(Status.version);
let LatestStatus =
    StatusSamples
    | summarize RowsAtTime = count(), take_any(*) by VM, EventTime
    | summarize InvalidTimeRows = sumif(RowsAtTime, isnull(EventTime)),
        arg_max(EventTime, *) by VM
    | extend ObservationQuality = case(
        isempty(VM), "unknown_vm",
        InvalidTimeRows > 0, "unknown_timestamp",
        RowsAtTime > 1, "ambiguous_latest",
        EventTime > WindowEnd + 5m, "future_timestamp",
        isempty(ServiceVersion), "unknown_payload",
        "observed")
    | extend TelemetryAge = WindowEnd - EventTime
    | extend Adoption = case(
        ObservationQuality != "observed", "unknown",
        TelemetryAge > FreshnessLimit, "stale",
        strcat(ServiceVersion, ".") startswith strcat(TargetAgentVersion, "."), "target",
        "other");
```

Select latest status **across versions before** classifying adoption. Otherwise
a downgrade can leave a historical target-version row looking current.
Malformed latest JSON or missing version remains unknown, rather than
resurrecting an older healthy row. Invalid producer timestamps anywhere in a
VM's window conservatively make its ordering unknown. Duplicate/tied latest
timestamps are ambiguous, not deterministically ordered; inspect source records.

The native time restriction uses backend `TIMESTAMP`, not the parsed producer
timestamps.
Clock skew and delayed/replayed delivery still require investigation. Q01
measures **telemetry observation freshness**, not fresh underlying daemon state:
the periodic status payload does not include its original aggregate timestamp.

## Query catalog

### Q00 - Validate telemetry mapping and observation coverage

**Purpose:** Check that both streams have usable VM, version, and producer-time
fields before interpreting agent health. **Use:** parameters + both adapters.

```kusto
union
    (GenericSamples
    | summarize ObservedRows = count(),
        MissingVM = countif(isempty(VM)),
        MissingVersion = countif(isempty(ServiceVersion)),
        InvalidTimestamp = countif(isnull(EventTime))
    | extend Stream = "generic"),
    (StatusSamples
    | summarize ObservedRows = count(),
        MissingVM = countif(isempty(VM)),
        MissingVersion = countif(isempty(ServiceVersion)),
        InvalidTimestamp = countif(isnull(EventTime))
    | extend Stream = "status")
| project Stream, ObservedRows, MissingVM,
    MissingVersion, InvalidTimestamp
```

**Interpretation/limits:** Missing fields or zero rows require mapping,
configuration, scope, rollout, and delivery checks. Neither proves healthy
traffic or zero incidents. This is received evidence, not inventory coverage.

### Q01 - Latest observed agent versions and telemetry freshness

**Purpose:** Identify recently observed target-version VMs, other versions,
stale observations, and unknown evidence without hiding downgrades.
**Use:** parameters + status adapter.

```kusto
LatestStatus
| project VM, ProcessId, EventTime,
    TelemetryAge, ObservedAgentVersion = ServiceVersion,
    Adoption, ObservationQuality, RowsAtTime, InvalidTimeRows
| order by EventTime desc
| take 200
```

**Interpretation/limits:** `target` means a recent unambiguous observation of the
requested version family, not successful request forwarding. The output is a bounded
detail sample. VMs with no events in the window are absent; true fleet adoption
or missing-host alerts require an approved deployment inventory/denominator.
Status is normally reported about every 15 minutes; short-lived processes and
short degradation episodes can be missed.

### Q02 - Accept failure reports by process and listener

**Purpose:** Investigate descriptor exhaustion, retry backoff, and log
suppression on individual listeners. **Use:** parameters + generic-log adapter.

```kusto
AcceptReports
| project EventTime, VM, ProcessId,
    ServiceVersion, ListenerPort, FailureClass, StreakFailures,
    Suppressed, DurationMs, RetryMs
| order by EventTime desc
| take 200
```

**Interpretation/limits:** `StreakFailures` is cumulative until successful
acceptance; **never sum it across summaries**. A streak can contain different
error classes: the row's class describes that failure, not all prior failures.
`Suppressed` covers failures omitted from logs since the previous report,
excluding the reporting failure itself. Duplicate delivery can repeat rows.
Source: [AcceptFailures](../proxy_agent/src/proxy/proxy_server.rs).

### Q03 - Sustained accept-failure candidates

**Purpose:** Find failure observations crossing the diagnostic degradation
threshold quickly, without waiting for periodic status.
**Use:** parameters + generic-log adapter.

```kusto
AcceptReports
| where DurationMs >= 30000
| project EventTime, VM, ProcessId,
    ServiceVersion, ListenerPort, FailureClass, StreakFailures,
    DurationMs, RetryMs
| order by EventTime desc
| take 200
```

**Interpretation/limits:** These are historical sustained-failure candidates,
not the current health state or dedicated degradation events. Health changes
on a subsequent failed accept after 30 seconds; reporting and state-transition
timing need not coincide. Missing recovery telemetry does not establish an
ongoing failure. Use Q01/Q05 and local status for context.

### Q04 - Acceptance recovery and observed streak duration

**Purpose:** Confirm successful acceptance resumed after a failure streak and
inspect its reported duration. **Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| where Text contains "Proxy accept recovered:"
| extend ListenerPort = toint(extract(@"port=(\d+)", 1, Text)),
    StreakFailures = tolong(extract(@"failures=(\d+)", 1, Text)),
    Suppressed = tolong(extract(@"suppressed=(\d+)", 1, Text)),
    DurationMs = tolong(extract(@"duration_ms=(\d+)", 1, Text))
| project EventTime, VM, ProcessId,
    ServiceVersion, ListenerPort, StreakFailures, Suppressed, DurationMs
| order by EventTime desc
| take 200
```

**Interpretation/limits:** Recovery proves acceptance, not authorization,
upstream success, or full body delivery. Do not pair arbitrary failure/recovery
rows across restarts. PID is not a permanent process identity; reuse and missing
or duplicated events make exact episode reconstruction uncertain.

### Q05 - Latest observed health, fallback, and unknown evidence

**Purpose:** Review target-version diagnostics while retaining stale/unknown
observations that cannot safely be classified.
**Use:** parameters + status adapter.

```kusto
LatestStatus
| where Adoption in ("target", "stale", "unknown")
| extend AcceptHealth = case(
    Adoption != "target", "unknown",
    tostring(Status.proxyListenerStatus.states.acceptHealth)
        in ("healthy", "degraded"),
        tostring(Status.proxyListenerStatus.states.acceptHealth),
    "unknown")
| project VM, ProcessId, EventTime,
    ServiceVersion, Adoption, ObservationQuality, AcceptHealth,
    ObservedOverallState = tostring(Status.status),
    ObservedListenerState = tostring(Status.proxyListenerStatus.status),
    ObservedFallback = tostring(Status.auditFallback.fallbacked)
| order by EventTime desc
| take 200
```

**Interpretation/limits:** Only `target` rows are attributed to the requested version family.
Other projected values are raw observations, not current-health assertions.
Missing `acceptHealth` is unknown, not healthy; degraded health intentionally
does not change overall `SUCCESS`, listener `RUNNING`, or fallback. This payload
reports the selected aggregate listener, not every overlapping listener/port.
The nullable fallback field is not forced to false. No fallback reason or raw
status message is projected.

### Q06 - Connection deadline and forced-drain diagnostics

**Purpose:** Spot a change in observed timeout categories after rollout.
**Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| extend Category = case(
    Text contains "Proxy connection initialization timed out", "initialization",
    Text contains "Upstream response headers timed out after upload inactivity",
        "upstream_response_headers",
    Text contains "header from client timeout", "downstream_headers",
    Text contains "Proxy socket inactivity timeout"
        or Text contains "Proxy connection inactivity timeout", "body_or_duplex_idle",
    Text contains "Proxy connection drain timed out after", "forced_drain",
    "")
| where isnotempty(Category)
| summarize ObservedRows = count()
    by ServiceVersion, VM, ProcessId,
        bin(EventTime, 1h), Category
| order by EventTime desc, ObservedRows desc
| take 200
```

**Interpretation/limits:** Counts are diagnostic rows, not unique requests,
connections, or a failure rate; a single failure can emit multiple messages.
Hyper's downstream-header wording is dependency-version-specific. Threshold
context and error paths:
[server](../proxy_agent/src/proxy/proxy_server.rs),
[upstream client](../proxy_agent/src/proxy/proxy_connection.rs), and
[transport](../proxy_agent/src/proxy/connection_limits.rs).
Logger-to-telemetry filtering can hide categories.
Connection-error logs preserve nested Hyper I/O causes using Debug formatting.
An upstream body error does not necessarily fail the upstream driver future;
downstream connection-error diagnostics can carry its cause instead. This query
does not establish that every body timeout produced a delivered event.

### Q07 - Configured process connection budget

**Purpose:** Verify the budget/headroom selected when a process first initializes
its shared admission controller. **Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| where Text contains "Proxy connection budget:"
| extend ConfiguredBudget = toint(extract(@"budget: (\d+)", 1, Text)),
    ReservedHeadroom = toint(extract(@"headroom=(\d+)", 1, Text))
| project EventTime, VM, ProcessId,
    ServiceVersion, ConfiguredBudget, ReservedHeadroom
| order by EventTime desc
| take 200
```

**Interpretation/limits:** This is a startup configuration observation, **not**
current utilization, active TCP count, or open-descriptor count. Long-running
processes may have no startup row in the window. Linux headroom is a budgeting
allowance, not guaranteed free descriptors. On Windows the fixed socket budget
does not imply a POSIX descriptor reserve.
Source: [budget initialization](../proxy_agent/src/proxy/connection_limits.rs).

### Q08 - Cumulative handled HTTP requests

**Purpose:** Inspect the existing request counter without mislabeling it as
active TCP connections. **Use:** parameters + status adapter.

```kusto
LatestStatus
| where Adoption == "target"
| project EventTime, VM, ProcessId,
    ServiceVersion,
    CumulativeHttpRequests = tolong(Status.proxyConnectionsCount)
| order by EventTime desc
| take 200
```

**Interpretation/limits:** The counter increments when handling an HTTP request,
not on successful completion, and never decrements on disconnect. Keep-alive can
carry multiple requests per TCP connection. Do not sum snapshots or derive a
rate across process restarts/PID reuse. Missing or out-of-range conversion stays
null, not zero. Source:
[request increment](../proxy_agent/src/proxy/proxy_server.rs) and
[status counters](../proxy_agent/src/shared_state/agent_status_wrapper.rs).

### Q09 - Optional Linux process-memory observations

**Purpose:** Correlate resident memory, swap, and high-water usage with connection
incidents when this diagnostic is already available.
**Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| where Text contains "Current process memory usage: MemStatus"
| extend ResidentKiB = tolong(extract(@"vmrss_kb: Some\((\d+)\)", 1, Text)),
    SwapKiB = tolong(extract(@"vmswap_kb: Some\((\d+)\)", 1, Text)),
    HighWaterKiB = tolong(extract(@"vmhwm_kb: Some\((\d+)\)", 1, Text))
| project EventTime, VM, ProcessId,
    ServiceVersion, ResidentKiB, SwapKiB, HighWaterKiB
| order by EventTime desc
| take 200
```

**Interpretation/limits:** Linux-only TRACE logging. The shipped Info
`fileLogLevelForEvents` setting normally excludes it from Kusto even when a local
TRACE file contains it. This catalog does **not** enable verbose production
logging; obtain separate approval for configuration/volume changes. Missing
`Some(...)` values stay null. Memory usage is not descriptor usage or proof of a
leak. Source: [memory monitor](../proxy_agent/src/proxy_agent_status.rs).

### Q10 - General warning/error observation baseline

**Purpose:** Identify affected diagnostic producers during rollout, including
failures not covered by the focused connection queries.
**Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| where Level in ("error", "warn", "warning")
| summarize ObservedRows = count()
    by ServiceVersion, Task, Level,
        bin(EventTime, 1h)
| order by EventTime desc, ObservedRows desc
| take 200
```

**Interpretation/limits:** This is row volume, not unique incidents or a
traffic-normalized release comparison. Compare equivalent time windows,
workloads, logging configuration and rollout populations before making a
regression claim. Raw messages are deliberately not projected. Generic log
filtering and delivery loss still apply.

### Q11 - Connection admission rejections

**Purpose:** Detect capacity saturation that closes new downstream sockets before
identity lookup or upstream creation. This distinguishes working accepts with an
exhausted connection budget from Q02's OS accept errors.
**Use:** parameters + generic-log adapter.

```kusto
TargetLogs
| where Text contains "Proxy connection admission rejected:"
| extend ListenerPort = toint(extract(@"port=(\d+)", 1, Text)),
    RejectedDelta = tolong(extract(@"rejected=(\d+)", 1, Text))
| summarize SummaryRows = count(), SumRejected = sum(RejectedDelta),
    InvalidDeltaRows = countif(isnull(RejectedDelta))
    by ServiceVersion, VM, ProcessId, ListenerPort, bin(EventTime, 1h)
| extend ReportedRejected = iff(InvalidDeltaRows == 0, SumRejected, long(null))
| project EventTime, VM, ProcessId, ServiceVersion, ListenerPort,
    SummaryRows, ReportedRejected, InvalidDeltaRows
| order by EventTime desc
| take 200
```

**Interpretation/limits:** The emitted count is a **delta**, including the current
rejection and earlier unreported rejections, not a cumulative snapshot or active
connection count. Sum each delivered summary once. The first rejection reports
immediately; later summaries are at most once per 30 seconds across successful
admissions, plus an optional retirement-tail flush. A quiet tail waits for another
rejection or retirement; crash, filtering, telemetry loss, or duplicate delivery
can omit or duplicate counts. Parse overflow or malformed deltas produce a null total
and a nonzero invalid count, not a zero-rejection claim. Bins reflect summary
emission, not the individual rejection times.

Clients observe closure/reset, not an HTTP overload response. Rejection does not
set accept health to degraded or change authorization/fallback. There is no
admission waiting queue; each accepting listener may briefly use one reserved
descriptor to reject. The existing bounded audit LRU can still lose unconsumed
records under kernel-backlog bursts/rejected-record churn. This query cannot
prove audit retention, active utilization, or identity-worker availability.
Source: [admission](../proxy_agent/src/proxy/connection_limits.rs) and
[bounded summaries](../proxy_agent/src/proxy/proxy_server.rs).

## Known gaps and operational cautions

| Gap | Current state / required follow-up |
|---|---|
| G1 Active TCP connections per listener/process | Not exported. The internal cumulative TCP ID counter and Q08 are not active gauges. Add lifecycle-correct instrumentation and a query under a separately approved implementation. |
| G2 Admission utilization | Not exported. Budget minus available permits includes initializing/draining connections and cleanup-held leases; it is not an exact active-connection count. There is no admission capacity-wait queue. Track these concepts separately. |
| G3 Upstream socket count / total process descriptors | Not exported. A connection budget covers proxy socket ownership, not all process descriptors. |
| G4 Dedicated accept-degraded transition | Not emitted. Q03 is a candidate query; Q05 samples periodic status and can miss brief episodes. |
| G5 Backend validation | Table destinations are user-provided; backend field mappings, fleet inventory, deployed binary versions, and Kusto execution remain unverified. Operator validation is required. |
| G6 Identity lookup capacity and residual audit loss | No worker-utilization, stuck-lookup, or audit-eviction signal is exported. Q06 can observe initialization deadlines but cannot prove their cause. Eight stuck native jobs can block cache misses and service shutdown; the alert-only queue can grow while waiting. Q11 does not prove audit availability under kernel/backlog churn. |

Generic errors pass through
[configured telemetry filtering](../proxy_agent/src/common/logger.rs);
connection diagnostics use
[ConnectionLogger](../proxy_agent/src/proxy/proxy_connection.rs).
Recovery explicitly enqueues an event. Neither enqueueing nor a quiet query
guarantees delivery: bounded queues, resource exhaustion, truncation (4 KiB),
redaction, delayed sending, and restarts can affect evidence.
See [telemetry flow](TelemetryEventFlow.md) for buffering and sending.
Invalid JSON can be a serialization error or truncation, not necessarily a
backend parser bug. Queries intentionally avoid projecting raw message payloads.
