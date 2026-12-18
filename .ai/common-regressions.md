# Common regression scenarios

Status, requested owner role, and evidence revision: [context registry](context.json).

These are regression contracts supported by checked-in tests or implementation
comments. They are **not claims of production incidents**, exhaustive coverage,
or successful execution at the current commit. Search the named test in its linked
source and inspect its assertions before relying on it.

| Scenario and rationale | Existing evidence |
|---|---|
| Audit denial still forwards, while enforce denial and elevation checks retain endpoint-specific meaning | `wireserver_authenticate_test`, `imds_authenticate_test`, `hostga_authenticate_test`, and `authorize_skip_sig_test` in [proxy_authorizer.rs](../proxy_agent/src/proxy/proxy_authorizer.rs) |
| Canonicalization rejects unsupported inputs and remains idempotent; shadow/enforce handoff does not silently change which result decides | `userinfo_rejected_at_pipeline_entry`, `allowed_methods_are_accepted_others_rejected`, `non_http_schemes_rejected`, and `canonical_form_is_idempotent` in [canonical/mod.rs](../proxy_agent/src/proxy/canonical/mod.rs); `shadow_compare_returns_canonical_decision_for_enforce_handoff` in [authorization_rules.rs](../proxy_agent/src/proxy/authorization_rules.rs) |
| Skip-signature behavior must remain stable rather than being "simplified" during HTTP changes | `should_skip_sig_test` in [hyper_client.rs](../proxy_agent_shared/src/hyper_client.rs) |
| Runtime handoff cancels old bind retries without overwriting the desired listener; policy-update failure must not make old ports permanently unusable | `handoff_cancels_bind_retries_without_overwriting_desired_listener` and `policy_update_failure_keeps_new_runtime_and_allows_old_port_reuse` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) |
| Removing an already absent redirect policy succeeds without querying first; other native and API errors remain failures. Audit-entry deletion keeps its existing behavior | `policy_map_delete_accepts_success_and_repeated_absence` in [Windows BPF operations](../proxy_agent/src/redirector/windows/bpf_prog.rs) and [Linux redirector](../proxy_agent/src/redirector/linux.rs), plus their `policy_map_delete_preserves` tests, exercise result handling without loading eBPF. Linux returns failure and logs the original syscall context for genuine delete errors; missing entries do not emit failed-delete messages. These synthetic tests do not establish native runtime error mapping, endpoint sequencing, or kernel race behavior. |
| A missing status directory must be created before authorization-rule snapshots are exported | `missing_status_directory_allows_rule_export` in [key_keeper.rs](../proxy_agent/src/key_keeper.rs) starts with an absent nested status directory, invokes the real directory wrapper, then requires a real rule update to export exactly one matching, typed-deserializable snapshot. The test manually invokes initialization, so it cannot detect removal of the startup call. It does not execute polling, change ACLs, or check rule semantics. |
| The shared directory helper must return metadata errors rather than panic, preserving the original I/O error kind and native error code when present | `try_create_folder_returns_metadata_errors` in [misc_helpers.rs](../proxy_agent_shared/src/misc_helpers.rs) establishes a metadata error using a NUL-containing path, then requires `Error::Io` with matching kind and optional native code. No filesystem changes or permission changes are made. Existing directory-creation and existing-file behavior remain unchanged; callers remain responsible for handling returned errors. |
| Local-port handoff starts the desired listener before updating redirection. If readiness fails, do not stage that port or commit provisioning: cancel/join the candidate, await redirector shutdown, and retire the old listener only if shutdown reports success, regardless of soft audit. Keep the desired listener STOPPED with its bind failure, record the failed selection in `last_selected_local_port`, and return false so the caller does not start a redirector or repeatedly retry the unchanged port | `failed_handoff_stops_redirector_before_old_listener` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) checks failed readiness, unchanged redirector port, original bind cause, redirector-task completion before old-listener cancellation, runtime cleanup, old-port reuse, and unchanged-port reconciliation suppression. `healthy_soft_audit_then_failed_port_change_reports_original_fallback` covers the soft-audit reason after shutdown. Synthetic redirector tasks establish ordering, not kernel detachment. Stopped interception permits direct host traffic; it is not fail-closed. |
| A ready replacement must stop/join a previous-port redirector that is not yet RUNNING before retiring the old listener; the caller can then start a redirector for the selected port. Readiness timeout is not startup success, and the returned runtime still requires cleanup | `handoff_cancels_bind_retries_without_overwriting_desired_listener` checks synthetic redirector-task completion before old-listener cancellation with policy updates deferred. `startup_timeout_returns_owned_runtime_until_explicit_cleanup` checks false readiness and explicit cancellation/join cleanup in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs). These are not full coordinator-loop, shutdown-during-readiness, or platform-close-error tests. |
| Both failed-readiness and ready-candidate handoffs must retain the old listener when redirector close reports an error; neither may promote the candidate | `failed_listener_handoff_retains_old_listener_on_close_error` and `ready_listener_handoff_retains_old_listener_on_close_error` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) install a poisoned mutex around an unloaded BPF object, exercising the real close-error path. Both check false return, old runtime/thread ownership and uncancelled token, old port still bound, candidate STOPPED and port reusable, unchanged redirector port, close/poison diagnostics, and path-specific selection bookkeeping. The old listener is deliberately uncommitted to isolate the assertion that `LISTENER_READY` stays unset; this observes provisioning effects, not the private candidate commit token. Tests do not establish native/kernel detach or repeated-close recovery. |
| Cancellation overlapping successful redirector startup must propagate startup-task cleanup errors into the current shutdown decision. A successful second close of an empty BPF slot must not mask the first failure or allow listener retirement; task join failures also make shutdown unsuccessful, while explicit cleanup is still attempted | `cancelled_start_completion_returns_cleanup_error_before_empty_slot_close` in [redirector.rs](../proxy_agent/src/redirector.rs) tests the real startup-completion phase after cancellation, a poisoned-object close error, and subsequent empty-slot close success. `failed_listener_handoff_retains_old_listener_after_startup_cleanup_error` and `ready_listener_handoff_retains_old_listener_after_startup_cleanup_error` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) use a cancellation-triggered cleanup task and check old ownership/binding, candidate cleanup, original diagnostics, and false return despite the successful second close. `stop_redirector_preserves_task_and_close_errors` covers both cleanup-result and task-join failures with an additional explicit-close error. Ordinary startup failure remains status-driven; `Redirector::start` returns cancellation-cleanup results, not startup health. These tests do not load BPF or prove a real startup race, native detach, or recovery on a later shutdown attempt. |
| Same-port reselection always records `last_selected_local_port` before checking listener health; it means the last processed port selection, not the last healthy listener. The return value remains true only for RUNNING. If failed handoff to B and failed redirector shutdown retain A, selecting A again must replace the recorded B even when A is STARTING or STOPPED; otherwise repeated handoff shortcuts can skip timeout and soft-audit reconciliation | `same_port_reselection_records_selection_for_every_listener_state` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) seeds retained runtime A and recorded selection B independently for RUNNING/STARTING/STOPPED. It checks selection becomes A in every case, success only for RUNNING, and `should_reconcile_proxy_port` changes from true to false. This synthetic branch test does not execute the preceding failed handoff/shutdown or the full timeout/soft-audit loop. Recording selection allows later reconciliation; it does not repair the original redirector shutdown failure. |
| Soft-audit cleanup retains the last selected port: unchanged ports must not restart a stopped pair, genuine port changes still reconcile, and disabling soft audit still restarts once | `soft_audit_stop_does_not_reconcile_the_selected_port_again`, `changed_port_is_selected_once_after_soft_audit_stop`, `disabling_soft_audit_restarts_listener_at_the_selected_port_once`, and `disabling_soft_audit_restarts_a_non_running_pair_once` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs); `wire_server_soft_audit_status_updates_gpa_status` in [key_keeper.rs](../proxy_agent/src/key_keeper.rs). Listener recovery tests simulate redirector state without loading eBPF; they do not establish missing-driver VM recovery. |
| A healthy soft-audit pair that later fails captures the original cause before partner cleanup; every fallback reconciliation then overwrites the reason with current STOPPED-module messages, which may include coordinator cleanup text | `healthy_soft_audit_then_failed_port_change_reports_original_fallback`, `soft_audit_overwrites_fallback_reason_on_every_reconciliation`, and `healthy_soft_audit_does_not_create_or_retain_a_fallback_reason` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) check exact serialized reasons, replacement without disabling soft audit, no message accumulation, null while healthy/disabled, and a fresh reason after reenable or recovery. These controlled tests do not establish full coordinator-loop or concurrent-mode-transition behavior. |
| Recovery clears the stored fallback reason only when the redirector and desired listener are both RUNNING; another running listener or partial recovery must not hide a failure | `fallback_reason_clears_only_for_running_desired_pair` in [agent_status_wrapper.rs](../proxy_agent/src/shared_state/agent_status_wrapper.rs) checks non-RUNNING states, selection of an already-running listener, listener-last recovery, and repeated stale writes after recovery. `healthy_soft_audit_then_failed_port_change_reports_original_fallback` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) corrects an occupied port to a free port, checks exact null `auditFallback` after recovery without disabling soft audit, and captures a later failure. The actor clears after each action using its current pair snapshot; aggregate reads remain non-atomic and redirector state is simulated. |
| Oversized UTF-8 status messages must truncate at a character boundary, retaining the ellipsis, without aborting fallback capture or healthy-partner cleanup | `module_status_truncates_at_utf8_boundaries_with_ellipsis` in [agent_status_wrapper.rs](../proxy_agent/src/shared_state/agent_status_wrapper.rs) checks ASCII/Unicode byte boundaries and unchanged raw messages; `non_ascii_fallback_capture_completes_healthy_partner_shutdown` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) checks the 1023-ASCII-byte plus two-byte-character case, exact captured/serialized reason, listener cancellation/removal, STOPPED status and port reuse. Redirector state is simulated; this is not full coordinator-loop or VM validation. |
| Recurring fallback capture and status publication must not emit truncation warnings on successful reads; changed-message diagnostics remain in the setter, and every reconciliation still refreshes the reason | `repeated_oversized_fallback_capture_does_not_log_or_skip_refresh` in [runtime_coordinator.rs](../proxy_agent/src/runtime_coordinator.rs) uses an isolated child process with a real file logger: unchanged oversized messages add no log bytes across repeated capture/publication, stale reasons are replaced, and new messages (including changes beyond the retained prefix) still log once. Exact UTF-8-safe reasons and raw messages are checked. The removed event call coupled file logging and telemetry enqueue; this is not independent telemetry-delivery or VM evidence. |
| Equal installed/bundled versions can still require update recovery when running status is absent or reports an old version | `test_determine_update_action` and the `ResumeInterruptedUpdate` rationale in [service_main.rs](../proxy_agent_extension/src/service_main.rs) |
| Health reporting must distinguish stale status from fresh status | `test_stale_status_timestamp_greater_than_5_minutes` and `test_fresh_status_timestamp_within_5_minutes` in [service_main.rs](../proxy_agent_extension/src/service_main.rs) |
| Windows setup diagnostics must name the actual missing/stopped eBPF dependencies | `both_not_installed_returns_both_names`, `core_running_ext_stopped_returns_ext_only`, and related Windows-only tests in [setup main.rs](../proxy_agent_setup/src/main.rs) |
| Secret redaction must remain correct with concurrent callers, but its existence must not be mistaken for automatic logger protection | `test_redact_secrets`, `test_redact_secrets_string`, and `test_redact_secrets_from_concurrent_callers` in [secrets_redactor.rs](../proxy_agent_shared/src/secrets_redactor.rs) |

## Directory-initialization evidence scope

The directory-initialization row was added against base HEAD
`2cce6e3e441f8453b608ef2639b99a5969e0f29e`, with the local KeyKeeper fix and
regression test initially uncommitted. The registry evidence revision identifies
that baseline, not a commit containing the fix. Other rows were not revalidated
by this update. After consolidation, the KeyKeeper test covers only missing
directory creation and real snapshot export. Metadata-error coverage remains in
the shared-helper test, using an invalid path without changing permissions.
Full service startup, Linux/ARM64, and native access-denial behavior still need
separate evidence.

The shared-helper regression was added against the same base HEAD, preserving
the then-uncommitted KeyKeeper and test-lint fixes. Only the metadata-error
branch of the shared helper changed from panic to returned I/O error. Existing
callers now reach their established error paths; this is not evidence that
service startup, installation, or telemetry persistence recovers successfully.

## Policy-deletion evidence scope

The policy-deletion row was added against base HEAD
`56fd9baa4406eb1b85d77e3f62cab0a67e322b4d`, with implementation and tests
initially uncommitted. That historical baseline is not a commit containing the
new behavior. Other rows were not revalidated by that update.
Windows/Linux native runtime mapping and endpoint reconciliation
still need platform evidence beyond the synthetic result-handling tests.

## Local-port handoff evidence provenance

The original handoff entries were inspected against the then-uncommitted
[runtime coordinator](../proxy_agent/src/runtime_coordinator.rs) on 2026-12-08:
base HEAD `353e29592094194c16219127d77e825ae15e2cd1`, source SHA-256
`3a75df39b34f9a2b293cc3e654b764761c11bca013023772afd72ed37fd5729c`.
This historical snapshot is distinct from the latest source inspection below;
it does not identify the current working tree or revalidate every other row.

Author-run Linux x86_64 checks at this source snapshot passed:
`cargo test -p azure-proxy-agent runtime_coordinator::tests -- --test-threads=1`
(26 tests) and
`cargo test -p azure-proxy-agent shared_state::agent_status_wrapper::tests -- --test-threads=1`
(12 tests). These results precede this documentation update; they do not establish
Windows/ARM64 behavior, actual kernel detachment, or service/VM recovery.

The restored non-RUNNING-redirector cleanup branch and unconditional same-port
selection bookkeeping were source-inspected on 2026-12-08 against base HEAD
`2c4d7b10e190afa96160fe7b39041e1e588f33f7`, uncommitted source SHA-256
`989f459649e84820ef4380cf0c912a95dcda1923b61b955b7fd4feb8dac0320e`.
At that documentation-only update, the registry's
`common-regressions.evidence_revision` identified this baseline, not a commit
containing those uncommitted edits. No runtime tests were
rerun for that documentation-only update; the historical 26/12 results above do not
validate the latest source snapshot or establish same-port reselection coverage.
Recheck source, assertions, and snapshot identities after subsequent changes.

The same-port regression was added on 2026-12-08 against base HEAD
`723796b9f9babae2795034d19cfea2579965f9b9`, with uncommitted source SHA-256
`71e9c02c892579d729eee2e9d471d98f6c5fd5495e40ccf67387ccf2256aa746`.
Author-run Linux x86_64 validation passed at 04:11 UTC:
`timeout 120s cargo test -p azure-proxy-agent runtime_coordinator::tests -- --test-threads=1`
(27 tests, including the three-state same-port regression). At that update, the
registry evidence revision identified this baseline, not the uncommitted test. No production code
was changed. Full-loop recovery, preceding shutdown failure, and platform/kernel
behavior remain outside this synthetic regression's evidence.

The close-error regressions were added on 2026-12-08 against base HEAD
`dedab47f00fd65a4bedbe70e5ff6ef8f605c76ba`, with uncommitted coordinator SHA-256
`9dff1a6006c731c7b05e8aa71ea8d0ac2c61b2096d7341b8372a5049acfa7a51`
and [Linux fixture source](../proxy_agent/src/redirector/linux.rs) SHA-256
`33ed17ccb2519206736719a87624bbe802ca7c30b49e12b3e5f8af2fd748375c`.
Author-run Linux x86_64 validation passed at 04:31 UTC:
`timeout 120s cargo test -p azure-proxy-agent runtime_coordinator::tests -- --test-threads=1`
(29 tests). Linux gains a test-only empty `Default` fixture; no production
algorithm changes or kernel loading are involved. Windows uses its existing empty
object constructor but was not compiled or executed. At that update, the registry
evidence revision identified this baseline, not the uncommitted tests.

Startup-cancellation cleanup propagation was added on 2026-12-08 against base HEAD
`87260eae1f6b4a8c2cbd939043de78f08394ee8e`, with uncommitted coordinator SHA-256
`c9f011061fe23d2390340e981f1a8aa8e66205496e7ad4a39d94182dd6a213fa`
and [redirector source](../proxy_agent/src/redirector.rs) SHA-256
`c013ccb2eb1f7b0c562873ece1403d21bbbfdddf4fccd1186db4f3d6b705775d`.
Author-run Linux x86_64 validation passed at 18:55 UTC:
`timeout 120s cargo test -p azure-proxy-agent runtime_coordinator::tests -- --test-threads=1`
(32 tests) and
`timeout 120s cargo test -p azure-proxy-agent redirector::tests -- --test-threads=1`
(4 tests). Temporarily restoring the old shutdown-success calculation made both
`after_startup_cleanup_error` handoff tests fail as expected: one released the old
runtime, and the other incorrectly completed the handoff. The fix was restored.
The registry evidence revision identifies the baseline, not these uncommitted
changes. Startup completion and coordinator error propagation are tested
separately without real BPF startup; later-attempt recovery remains unverified.

Successful readiness still uses the existing non-transactional endpoint-policy
updates. Partial policy-update failures and destructive-close/repeated-close
uncertainty remain unverified residual risks, not accepted behavior or evidence
that every redirect destination is always backed by a GPA-owned listener.

## Gaps and history

Unit assertions do not establish full VM restart, kernel load, power interruption,
or rollout safety. Select additional scenarios from [deployment safety](deployment-safety.md)
and record what was not run.

No external incident or PR archive is enrolled: `approved_history` in the
[registry](context.json) is empty. Do not fill missing history with guesses.
When approved historical evidence becomes available, add the minimized reference,
affected contract, synthetic reproducer or regression-test link, and remaining
limitations. Keep observed test contracts separate from confirmed historical
failures and from future failure hypotheses.
