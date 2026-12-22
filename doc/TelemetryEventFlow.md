# Telemetry Event Flow

This document describes how telemetry events are produced, buffered, read, and
sent out of the VM by the GuestProxyAgent.

The telemetry system lives in `proxy_agent_shared/src/telemetry/` and is a
**producer → disk buffer → reader → queue → wire-server** pipeline composed of
four cooperating async tasks. All four are spawned in
[provision.rs](../proxy_agent/src/provision.rs).

## End-to-end flow

```mermaid
flowchart TD
    A["Code calls write_event / report_extension_status_event"] --> B["event_logger<br/>in-memory EVENT_QUEUE"]
    B -->|"60s loop / async: try_enqueue (direct)"| D["TELEMETRY_EVENT_QUEUE"]
    B -.->|"fallback when direct send fails / no config"| C["Events dir<br/>N.json / extension_N.json"]
    C -->|"EventReader.process_once (300s)"| D
    C -->|"EventReader.process_extension_status_events (60s)"| D
    B -->|"common_state.notify_telemetry_event()"| E["EventSender"]
    D --> E
    E -->|"batch to XML, <64KB"| F["WireServerClient<br/>POST 168.63.129.16:80<br/>/machine/?comp=telemetrydata"]
    F --> G["Azure Host / Kusto"]
```

## Telemetry events and Kusto tables

The [TelemetryEvent enum](../proxy_agent_shared/src/telemetry/telemetry_event.rs)
represents the producer variants. The following backend destinations are
user-provided mappings, not routing configured by the Rust enum:

| Telemetry event variant | Kusto destination table |
|---|---|
| `GenericLogsEvent` | `GuestAgentGenericLogs` |
| `ExtensionEvent` | `GuestAgentExtensionEvents` |
| `PerfCounterEvent` | `GuestAgentPerformanceCounterEvents` |

See the [current Kusto query catalog](KustoQueries.md) for query purposes,
adapters, and signal availability. Destination names do not establish that every
counter exists; backend column mappings and query execution remain unverified.

## Stage 1 — Production (in-memory)

File: `proxy_agent_shared/src/telemetry/event_logger.rs`

- Application code calls `write_event` / `write_event_only` (generic logs) or
  `report_extension_status_event` (extension status).
- `write_event` / `write_event_only` **always** push the event into a bounded
  in-memory `EVENT_QUEUE` (capacity 1000). Messages are truncated to 4 KB
  (`MAX_MESSAGE_LENGTH`).
- A background loop in `event_logger::run_event_loop` wakes **every 60 seconds**
  and drains `EVENT_QUEUE`. The loop is started through one of two entry points:
  - `event_logger::start_with_direct_send` (proxy agent service): each event is
    first attempted on the **direct in-memory send path**
    (`event_sender::try_enqueue_generic_event`), which converts it and pushes it
    straight into the `EventSender`'s `TELEMETRY_EVENT_QUEUE`. If at least one
    event was enqueued directly, the loop calls
    `common_state.notify_telemetry_event()` to wake the sender. Only events that
    cannot be enqueued directly fall back to disk.
  - `event_logger::start` (disk-only, e.g. the extension): the loop buffers
    every event on disk and never references the direct send path. Keeping the
    direct-send code out of this entry point lets dead-code elimination drop the
    `event_sender` machinery from binaries that only buffer to disk.
- `report_extension_status_event` (async) tries the direct path first via
  `event_sender::try_enqueue_extension_event` and, on success, notifies the
  sender and returns; otherwise it falls back to disk.

### DirectSendConfig

- `DirectSendConfig` is defined in `event_logger.rs` and carries the
  `execution_mode`, `event_name`, optional `version`, and a `CommonState`
  handle (used to notify the sender).
- It is passed into `event_logger::start_with_direct_send(..., direct_send_config, ...)`
  by the proxy agent service (see [provision.rs](../proxy_agent/src/provision.rs))
  and also cached in a static `DIRECT_SEND_CONFIG` so
  `report_extension_status_event` can use it.
- The `execution_mode` / `event_name` / `version` match the `EventReader`
  configuration so events are shaped identically regardless of which path they
  take.

## Stage 2 — Disk buffer (fallback only)

- The on-disk buffer is now a **fallback**, used only when the logger is started
  without a `DirectSendConfig` (via `event_logger::start`) or the in-memory send
  queue (`TELEMETRY_EVENT_QUEUE`) is full/closed. This lets VMs without disk
  write permission still report telemetry over the direct path.
- Processes that pass a `DirectSendConfig` (the proxy agent service, via
  `event_logger::start_with_direct_send`) send most events directly. Processes
  that do not (e.g. the extension, which calls the disk-only `event_logger::start`)
  keep the original disk-only behavior.
- Two file types act as the durable fallback buffer:
  - Generic logs: `^[0-9]+\.json$` → `TelemetryGenericLogsEvent`
  - Extension status: `^extension_[0-9]+\.json$` → `TelemetryExtensionEventsEvent`
- If the direct send succeeds, the disk is never touched. If it falls back, the
  file-count cap (`max_event_file_count` for generic,
  `MAX_EXTENSION_EVENT_FILE_COUNT` for extension) still applies as backpressure.

## Stage 3 — Reading & enqueueing

File: `proxy_agent_shared/src/telemetry/event_reader.rs`

Two independent reader loops:

- `start` → `process_once` runs **every 300s**: reads generic `*.json` files,
  converts each to a `TelemetryEvent::GenericLogsEvent`, enqueues into
  `TELEMETRY_EVENT_QUEUE`, then **deletes the file**.
- `start_extension_status_event_processor` → `process_extension_status_events`
  runs **every 60s**: same for `extension_*.json` →
  `TelemetryEvent::ExtensionEvent`.
- Optional `EventReaderLimits` enforce max events/round and max file size;
  oversized files are deleted to avoid blocking.
- After enqueueing, each calls `common_state.notify_telemetry_event()` to wake
  the sender.

## Stage 4 — Sending out of the VM

File: `proxy_agent_shared/src/telemetry/event_sender.rs`

- `EventSender::start` waits on a `notify` (or cancellation). The notify is
  signaled both by `event_logger` (direct path) and by the `EventReader` (disk
  path) via `common_state.notify_telemetry_event()`. On notify it calls
  `process_event_queue`:
  1. Refreshes VM metadata via `WireServerClient` + `ImdsClient`.
  2. Builds `TelemetryEventVMData` (tenant, role, subscription, VM id, OS, RAM,
     CPU…).
  3. `send_events` batches queued events into `TelemetryData`, capping each
     payload at **64 KB** (`MAX_MESSAGE_SIZE`); oversized single events are
     dropped, otherwise re-enqueued.
  4. Serializes to the Azure telemetry XML format
     (`telemetry_event.rs`) with provider IDs:
     - Generic logs: `FFF0196F-EE4C-4EAF-9AA5-776F622DEB4F`
     - Extension status: `69B669B9-4AF8-4C50-BDC4-6006FA76E975`

## The actual exit point

File: `proxy_agent_shared/src/host_clients/wire_server_client.rs`

- `send_telemetry_data` POSTs the XML to the **Azure WireServer at
  `168.63.129.16:80`**, path `/machine/?comp=telemetrydata`, headers
  `x-ms-version: 2012-11-30` and `Content-Type: text/xml`.
- The sender retries up to **5 times with 15s backoff** on failure. This is the
  single egress path; from there the Azure host platform forwards events to its
  telemetry backend.

## Key design points

- **Durability:** events survive on disk between produce and send; only deleted
  after being enqueued for sending.
- **Backpressure at every stage:** bounded in-memory queues (1000), file-count
  caps, message-size caps (4 KB per message, 64 KB per payload).
- **Cancellation-aware:** all tasks listen to the shared `CancellationToken`;
  the sender closes `TELEMETRY_EVENT_QUEUE` on shutdown.
- **No signing required** for the telemetry POST (unlike other wire-server
  calls).

## Latency note

With the direct in-memory path enabled (proxy agent service):

- **Generic events** typically leave the VM within ~60 seconds (the
  `event_logger` loop interval), since they are enqueued straight into the send
  queue and the sender is notified.
- **Extension status events** are enqueued and notified as soon as
  `report_extension_status_event` runs.

On the disk **fallback** path (or in processes without a `DirectSendConfig`,
such as the extension):

- **Generic events** take up to ~6 minutes worst-case to leave the VM
  (60s flush + 300s read interval).
- **Extension status events** take up to ~2 minutes (60s flush + 60s read
  interval).

## Monitoring queries

Maintain the [current Kusto catalog](KustoQueries.md) with code and telemetry
changes. Git release tags preserve the catalog committed at their target
commits; no separate per-release catalog rename or copy is needed.

## Connection resource protection

The [proxy listener](../proxy_agent/src/proxy/proxy_server.rs) classifies descriptor
exhaustion separately from other accept errors. All accept errors use a
cancellation-aware retry delay starting at 100 ms, doubling to a 5-second cap.
The first failure is logged immediately; ongoing failures produce summaries at
most once per 30 seconds with listener port, class, total failures, suppressed
messages, elapsed milliseconds, and next retry delay. Successful acceptance
emits a recovery event and resets the streak. Flapping failures can still emit
repeated first-failure/recovery pairs; these events are not globally deduplicated.

After 30 seconds of consecutive failures, aggregate listener
`states.acceptHealth` becomes `degraded`; successful acceptance restores
`healthy`. This diagnostic does not change `ModuleState`, authorization, or
soft-audit fallback. Stop/start transitions clear stale accept health.

[Connection admission](../proxy_agent/src/proxy/connection_limits.rs) is shared
across all listener runtimes in the process:

- Linux: capacity is `min(256, (soft RLIMIT_NOFILE - 128) / 2)`, with saturating
  subtraction. A failed limit query or capacity below one stops listener startup
  with an explicit error. The limit is sampled once per process; changing it
  requires a restart to recalculate the budget.
- Windows: the budget is 256 connections; Winsock does not use POSIX descriptor
  limits.
- One permit covers the downstream socket and its upstream socket. The permit
  remains held by socket owners, including an upstream driver being cancelled.
  Admission is checked without waiting immediately after accept, before creating
  a connection task, resolving identity, or opening an upstream socket. A full
  budget closes the accepted socket instead of waiting for capacity: redirected
  clients must not sit in an admission queue while their audit records are
  evicted. The client observes closure/reset rather than an HTTP overload response.
  There is no user-space admission queue or idle capacity reservation; the OS
  listen backlog still applies. Each accepting listener may briefly hold one
  extra downstream descriptor, charged to reserved headroom, for this decision.
  Rejected records are left in the existing bounded kernel LRU maps (Linux 200,
  Windows 1000 entries), avoiding a blocking cleanup queue or late deletion after
  peer-key reuse. A kernel backlog burst or rejected-record churn can still evict
  an unconsumed accepted record; prompt rejection is not absolute audit retention.
- `Proxy connection admission rejected` warnings report rejection-count deltas,
  with listener port and reason. The first is immediate; subsequent summaries
  are at most once per 30 seconds, even across intervening successful admissions.
  Listener retirement flushes a final unreported tail. A quiet tail otherwise
  waits for the next rejection. Overload does not set accept health to degraded:
  socket acceptance itself is working. See [Q11](KustoQueries.md#q11---connection-admission-rejections).
- The Linux calculation allocates 128 descriptors for control-plane work,
  listeners, runtime infrastructure, logging, and telemetry. This is a budget,
  not a guarantee against unrelated descriptor leaks or more than 128 other
  descriptors. Service limits are not raised automatically.

The [connection context](../proxy_agent/src/proxy/proxy_connection.rs) owns its
upstream HTTP driver; destroying the context aborts that driver. Initialization,
including identity lookup and upstream connect/handshake, has an async 10-second
deadline. Accepted initialization is not immediately cancelled during listener
retirement: it may finish and process an already queued first request, subject
to the outer 30-second drain deadline.

Cache-miss identity resolution uses at most eight queued/executing blocking jobs
process-wide, submitted to the service runtime so stuck NSS/platform lookups do
not block async listener workers or listener-runtime destruction. The async
caller retains its socket and lease; timing out drops them without waiting for
native lookup completion. A started native lookup is not interruptible and keeps
its worker slot until return. All eight stuck jobs can prevent further cache-miss
resolution indefinitely and delay service-runtime shutdown. The existing
unbounded alert-only event channel can also accumulate while its claims consumer
waits for lookup capacity. These are residual operational limits, not claims of
bounded service shutdown or process-wide memory. Existing cache TTL and
identity-failure authorization behavior remain unchanged.

Hyper enforces a 10-second HTTP header-read deadline, which
also bounds idle time while waiting for the next request headers.

After request-body exhaustion (including terminal trailers), upstream response headers have a 30-second
deadline, extended by successful upstream writes so buffered uploads can finish.
An early final response does not wait for body exhaustion. Actual bytes read or
written on either socket refresh a shared 60-second inactivity deadline, bounding
idle connections and stalled body transfers without limiting total transfer
duration. Opposite-direction progress counts as activity for duplex transfers;
this is not an independent per-direction bandwidth or minimum-rate policy.
The existing 30-second listener-retirement drain deadline remains in effect.

Timeouts close the connection and produce diagnostics; a response-header timeout
uses the existing closed `502` response path when a response can still be sent.
An upstream header-time success summary does not prove that the entire streamed
response body was delivered; later body/inactivity failures have separate logs.
Fixed limits and deadlines require workload calibration before production rollout.
