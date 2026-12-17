# Author proof package

Status: draft author/reviewer contract; repository-owner review pending.
Contract revision: 4.

The [PR template](../.github/pull_request_template.md) is the canonical author
format. GPA Coding prepares it with explicitly planned/unknown evidence at early
checkpoints, completes it for final review, and refreshes it for the final
handoff. An engineer must be able to understand, verify, or reject the
change without reconstructing the author's intent from the entire diff.

## Required sections

Keep these eight level-two headings, in order, even for small or non-runtime
changes. Use a short explanation when a topic does not apply; never leave an
empty heading or an unresolved template placeholder as completed evidence.

| Section | Required substance |
|---|---|
| Intent | Problem, desired outcome, requirement reference or missing requirement, exclusions, authorship, and acceptance criteria with stable IDs |
| Implementation | What changed and why, affected files/components, relevant external contracts and reviewer lookups, assessed commit/comparison base, and working-tree identity when applicable |
| Behavior change | Observable before/after differences and affected OS/architecture; explicitly describe non-runtime effects for documentation/tooling changes |
| Risk | Proposed R0-R3 tier with reasons, realistic triggering scenarios, impact, verified or unverified recovery, and operational applicability/evidence matrix |
| Invariants | Contracts that must not change, linked implementation/test evidence, and remaining gaps |
| Validation | Acceptance-criteria-to-test-scenario traceability with meaningful assertions and coverage limits, exact checks/results/provenance, target and snapshot, dependency changes, independent review status, and unresolved findings |
| Reviewer attention | Up to three prioritized critical-code focus areas and material human decision records; disclose additional required inspection scope |
| Uncertainty | Assumptions, unverified behavior/platforms, unresolved human decisions/roles, and stale evidence |

Requirements come from the approved task or work item, not an agent's guess.
If acceptance criteria are missing, mark that explicitly, propose criteria for
confirmation, and do not label them approved or satisfied.

## External contracts and reviewer context

In Implementation, explain relevant APIs, SDK/OS calls, services, protocols, or
code maintained outside this repository. For each, connect the local caller to
the dependency/version, relied-on guarantee, and reason the change requires it.
Link authoritative documentation or external source at the relevant version and
section/symbol when available; identify inspected evidence versus unverified
references and explicitly missing sources/versions. A bare URL is not a rationale.

State whether the reviewer must look up that source, where exactly to look, and
what question to answer. Explain non-obvious code comments documenting required
ordering, ownership, error semantics, or compatibility workarounds. Identify
necessary-but-missing comments as gaps/proposed fixes; PR preparation does not
authorize code edits. Do not require comments for self-explanatory code.
Use local or supplied evidence by default: a reference is not permission to
retrieve external content or expand approved sources. When no external contract
is involved, give a short, reasoned Not applicable entry.

For each new or materially changed external call, include an
`external-contract` matrix in Implementation with these fields:

| Matrix ID / API and dependency or OS version / local caller | Authoritative source, exact section, and provenance | Inputs and preconditions | Terminal and continuation statuses | Owned resources and required drain/close/free ordering | Application-error and later-native-error precedence | Retry/concurrency semantics | Implementation and test/check mapping |
|---|---|---|---|---|---|---|---|
| EXT1 | Inspected supplied, repository-local, or externally retrieved source; snapshot/date | Required caller state and units | Include success, failure, partial, and repeat states | Include cleanup after application failure between native calls | State which error is authoritative | State whether completion is serial, resumable, retryable, or concurrent | Source locations plus executed scenario/check IDs |

The source record must identify the exact documentation path or URL, API
version, relevant status/remarks/error section, and when or from what snapshot it
was inspected. A URL, FFI declaration, SDK binding, or example without that
provenance does not verify the contract. Where a source was not approved for
retrieval or could not be verified, record the unresolved row and human decision.
For a material R2/R3 continuation, session, handle, transaction, or native
resource contract, that unresolved row prevents a Complete final assessment.

## Consolidation rules

Keep all eight headings and required template structure. Each fact has one
canonical home; other sections use stable IDs and concise references:

| Detail | Canonical home | References elsewhere |
|---|---|---|
| Requirement and acceptance criteria | Intent (`AC1`, etc.) | Map IDs rather than restating requirements |
| Approach and external-contract rationale | Implementation (`EXT1`, etc.) | Behavior change describes observable differences, not the approach again |
| External lifecycle/continuation contract and source provenance | Implementation (`external-contract` matrix; `EXT1`, etc.) | Validation maps each required cleanup/drain action and error-precedence branch to executed tests/checks |
| Failure impact and operational applicability | Risk (`OP01`-`OP12`) | Link to Validation scenario/check IDs and Uncertainty gap IDs |
| Preserved contract | Invariants (`INV1`, etc.) | Reference source and Validation scenario/check IDs |
| Test scenario, assertion, exact execution result, checkpoint, and finding disposition | Validation (`S1`, `CHK1`, existing checkpoint/finding IDs) | Risk, Invariants, and adversarial rows reference these instead of copying test payloads/results |
| Material human decision and owner/status/response | Reviewer attention (`D1`, etc.) | Uncertainty references unresolved decision IDs |
| Assumption, unverified scope, missing evidence, and stale evidence | Uncertainty (`G1`, etc.) | Reference gap IDs without repeating the full explanation |

PR bodies must use absolute HTTPS GitHub blob permalinks for verified committed
content, pinned to the assessed HEAD, in the form
`https://github.com/<owner>/<repo>/blob/<HEAD>/<repository-path>`. A link must
point to the repository where that exact HEAD is demonstrably reachable: prefer
the current branch's tracking remote, then another verified configured remote;
the comparison base's remote is not automatically the PR-head repository.
Normalize supported GitHub HTTPS and SSH/scp-style remotes, and reject
non-GitHub, ambiguous, credential-bearing, or unsupported URLs. Do not use
repository-relative paths in PR descriptions because GitHub resolves them from
the pull-request page. An advertised remote tip equal to HEAD proves publication.
Otherwise, prove that HEAD is an ancestor of an advertised tip using available
local objects; if the tip object is unavailable, the result is inconclusive.
Do not fetch additional refs or objects for this check or claim that absence from
the advertised tips proves that HEAD was not published.

Use a HEAD permalink only when the referenced content is present unchanged in
that commit. Identify staged, unstaged, mixed, or new content with a non-link
repository path, an available symbol, and a snapshot hash. A permalink to a
committed baseline must be labeled as baseline evidence. If commit publication
cannot be verified, record the missing publication/source context as an explicit
gap and do not fabricate a URL or request republication based only on absent
advertised tips.
Define every referenced ID and keep enough local context to understand why it matters.
Consolidation must not hide failed checks, unresolved findings, uncertainty,
material decisions, or additional required inspection scope. Group inapplicable
operational rows only with a specific shared reason accounting for all twelve IDs.

## Evidence rules

- Map every acceptance criterion to implementation and meaningful test/check
  evidence, or an explicit gap. Test existence or a green overall job alone
  does not establish that the criterion was tested.
- Describe test coverage by scenario in Validation: criterion/contract ID,
  implementation link, named test/file and new/updated/existing status, test layer,
  setup and triggering input/event/fault, expected observable assertions, and
  regression caught. Include relevant success, failure, and boundary cases
  actually covered; missing cases remain explicit gaps, not invented tests.
- Explain mock/fixture boundaries and what they cannot establish about real APIs,
  services, kernels, or platforms. Distinguish unit, integration, and VM evidence.
  Link scenario rows to exact execution records by check ID; a proposed scenario
  or inspected test is not an executed result. Reuse these rows for operational
  and adversarial mappings rather than maintaining duplicate test descriptions.
- Use **Passed / Failed / Pending / Not run / Unavailable / Not applicable** for
  deterministic evidence. Explain every Not applicable entry.
- Identify exact commands or CI jobs, OS/architecture/configuration, UTC time,
  assessed commit or content identity, and result links when available.
  Separate author-run results, supplied CI evidence, and source inspection.
- Never replace an actual failure with Not applicable. Preserve failed, pending,
  canceled, missing, and skipped evidence explicitly; canceled execution is Not
  run or Unavailable with the cancellation reason, not Passed.
- A configured workflow, test source, or compiled E2E harness is not evidence
  that a check or VM scenario executed. Consult [testing requirements](testing-requirements.md).
- For documentation-only changes, state why runtime checks are Not applicable
  and record relevant documentation checks if available. Do not invent a unit
  test run to fill a row.
- Identify dependency/feature changes and the actual scope of vulnerability and
  license evidence. A vulnerability audit does not establish license approval.
- Preserve existing dirty-work boundaries. HEAD alone cannot identify uncommitted
  content: use the task paths and hashes defined in the [agent workflow](agent-workflow.md).
- After fixes, refresh behavior, risk, criterion mapping, and validation. Results
  for older content must be labeled stale or given their earlier scope; recheck
  the snapshot before presenting them as current.
- Do not paste credentials, customer payloads, sensitive command output, raw
  production logs, or unrestricted incident details into the package.

## Independent review is separate evidence

Apply the [decision-focused review contract](decision-review.md). Account for
all twelve operational scenarios, including reasoned exemptions for non-runtime
changes. Link affected trust boundaries, state transitions, compatibility, and
recovery decisions to the assessed code locations, assertions/results, and gaps.
Recommendations are not human decisions; preserve actual response provenance
and reopen decisions invalidated by material changes. A concise package does not
certify unlisted code or remove critical implementation inspection.

The author package contains claims and provenance; the Guardian's consolidated
assessment independently checks them. It is not a replacement for the author
package, and the coding agent cannot fill in a favorable Guardian result itself.

Use independent-review states **Not performed / Complete / Limited / Unavailable /
Stale**. These differ from deterministic check states. Complete means the supplied
scope was assessed, not a safety certification or approval. Give the assessed
snapshot and report reference when available, and carry unresolved finding IDs,
dispositions, limitations, and required human decisions forward.

GPA Guardian checks all eight sections for substantive evidence, not just heading
presence. Missing sections, placeholders, unsupported claims, and missing results
become evidence gaps and a limited assessment where material; they are not
automatically production defects. Deterministic failures remain authoritative.

## Delivery and enforcement limits

Within Validation, include the [continuous review](continuous-review.md)
checkpoint IDs/phases/snapshots/results and adversarial scenario-to-test/result
mapping. Distinguish plan/increment review from final integrated review. Within
Uncertainty, retain unexecuted hypotheses and unavailable final review explicitly.
For enrolled pilots, use [local metrics](safe-decision-metrics.md) to record actual
effort/dispositions/outcomes when available; null is not zero or permission to
invent reviewer time. Do not publish sensitive metrics records in a public PR.

GPA Coding returns the completed eight-section package as PR-ready Markdown in
chat, incorporating the actual Guardian result after review. Do not create a
per-change Markdown file, overwrite a PR body, or publish anything unless asked.
When creating/updating a PR is authorized, preserve existing useful author content
and apply the package to the PR description rather than duplicating it in comments.

GitHub normally offers the default template for new PRs after it is available on
the default branch. Existing PRs and CLI/API-created PRs may bypass it; explicitly
use the template in those cases. Repository instructions guide agent behavior but
do not enforce PR-body completeness. This implementation adds no CI gate, hook,
automatic PR publication, or merge approval. Humans still judge evidence quality.
