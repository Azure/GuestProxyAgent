---
name: gpa-pr
description: "Prepare an evidence-backed GuestProxyAgent PR proof package without committing, pushing, or publishing."
argument-hint: "Optional comparison base (default: upstream/dev) and approved task context"
agent: GPA Coding
---

Prepare the PR proof package for the current feature branch compared with
`upstream/dev`, unless the user supplies a different comparison base.
Use [GPA Coding](../agents/gpa-coding.agent.md) and follow the
[independent agent workflow](../../.ai/agent-workflow.md).

1. Refresh the comparison base before calculating the PR delta. Default to
   `upstream/dev`. Resolve the selected base to an unambiguous remote branch;
   otherwise, ask for clarification. Check the selected remote with
   `git remote get-url <remote>`. If it is not configured, stop and ask the user
   to configure it. Only when the missing remote is `upstream`, return these
   setup commands; do not add or change remotes automatically:

   ```powershell
   git remote add upstream https://github.com/Azure/GuestProxyAgent.git
   git fetch upstream
   ```

   When configured, automatically fetch the selected remote branch without a
   separate confirmation. For the default base, run:

   ```powershell
   git fetch upstream refs/heads/dev:refs/remotes/upstream/dev
   ```

   For an explicit remote-branch override such as `upstream/main`, fetch that
   branch into its corresponding remote-tracking ref instead. If the supplied
   base is not an unambiguous remote branch, ask for clarification. Verify the
   refreshed ref and record its commit. If remote lookup, fetch, or ref resolution
   fails, stop and report the error and corrective action; do not continue with
   stale evidence or silently substitute another base. This request authorizes
   fetching only: do not run `git pull`, merge, rebase, switch branches, or change
   working-tree files.
2. Establish the approved intent, acceptance criteria, comparison base, and
   task-owned paths. Inspect Git status and the complete task delta, including
   committed, staged, unstaged, and relevant new files. Preserve and distinguish
   unrelated work. If the base is unavailable or the task scope is ambiguous,
   ask for clarification rather than silently substituting another base or
   inferring approval from the code.
3. Read the [repository PR template](../pull_request_template.md) and
   [proof-package contract](../../.ai/proof-package.md). Fill a copy, preserving
   its headings, comments, tables, checklist items, and order. Do not edit the
   reusable template. Replace placeholders with verified facts, explicit gaps,
   or justified Not applicable entries.

   Make the description understandable without requiring the reviewer to infer
   contracts from unfamiliar external code. In Implementation, explain each
   relevant out-of-repository API, SDK, OS call, service, or protocol dependency:
   local caller, version, relied-on guarantee, and why it matters to this change.
   Link authoritative documentation or external source at the relevant version
   and section when available. Distinguish inspected evidence from an unverified
   reference; if unavailable, record the missing source/version explicitly.
   State whether reviewer lookup is required, the precise section/symbol to
   inspect, and the question it resolves. Explain non-obvious code comments that
   preserve these contracts; missing necessary comments are gaps/proposed fixes,
   not authorization to edit code. Default to local or supplied evidence; links
   do not authorize external retrieval or expand the approved source scope.

   Keep each fact in its canonical section using the
   [consolidation rules](../../.ai/proof-package.md#consolidation-rules).
   Cross-reference stable IDs instead of repeating behavior descriptions,
   commands/results, test scenarios, risks, or decision records. Preserve all
   material failures and gaps; concision must not remove evidence.
4. Run appropriate existing validation according to the
   [testing requirements](../../.ai/testing-requirements.md). Record exact
   commands, targets, results, provenance, and the assessed snapshot. Obtain
   authorization before checks that modify services, install tools, or create
   cloud resources. Do not present missing, failed, or stale checks as passed.
   In Validation, map each acceptance criterion to named tests and describe
   scenario setup, input/event or fault, meaningful expected assertions, and the
   regression each would catch. Include relevant success, failure, and boundary
   cases actually covered; label missing cases as gaps, not existing tests.
   Distinguish new/updated from existing tests, unit from integration/VM checks,
   and mocked behavior from real dependency execution. Reuse check IDs for exact
   commands/results and disclose platform and mock limitations; test source or
   a green aggregate job alone is not scenario execution evidence.
5. Request final GPA Guardian review of the cumulative task with the pinned
   intake and draft proof package. Reuse earlier review evidence only if its
   scope and snapshot still apply. Follow the
   [checkpoint limits](../../.ai/continuous-review.md); do not invent earlier
   checkpoints or restart an exhausted review budget. If independent review
   cannot run, explicitly report Independent review not performed.
6. Return two separately labeled, copy-and-paste-ready blocks: **PR title** and
   **PR description**. Put only a concise, single-line, action-oriented title in
   the first fenced code block labeled `text`. Generate a change-specific title
   grounded in the inspected task delta; do not imply deployment, enforcement,
   passing validation, or publication without evidence. Do not include the title
   in the description or add a ninth template section.

   Return the completed PR description as raw Markdown in
   one fenced code block labeled `markdown`. Use an outer fence longer than any
   code fence inside the description so nested examples remain intact. Put only
   the PR description inside the block: all eight completed template sections,
   comments, tables, and checklist items, with no surrounding chat commentary,
   tool transcripts, or unresolved placeholders.

   PR-description file and symbol links must be absolute HTTPS GitHub blob
   permalinks pinned to the assessed HEAD when they refer to content present
   unchanged in that verified commit:
   `https://github.com/<owner>/<repo>/blob/<HEAD>/<repository-path>`. Do not use
   repository-relative targets such as `.ai/proof-package.md`, `../path`, or
   `/path` in a GitHub PR description because GitHub resolves them relative to
   the pull-request page. Local filesystem paths are also prohibited.

   Choose the link repository deterministically. First use the current branch's
   configured tracking remote, then any other configured remote that demonstrably
   contains the exact assessed HEAD; do not assume the comparison remote contains
   the PR-head commit. Normalize supported GitHub HTTPS and SSH/scp-style remotes
   to `https://github.com/<owner>/<repo>` without `.git`, credentials, tokens, or
   SSH syntax. Use read-only `git ls-remote` output to inspect advertised tips.
   An advertised tip equal to HEAD directly proves publication; otherwise, when
   an advertised tip object is already available locally, use ancestry checking
   to prove that HEAD is an ancestor of that tip. Do not fetch additional refs or
   objects for this check; missing local objects make the ancestry result
   inconclusive, not proof that HEAD is unpublished. Reject non-GitHub, ambiguous,
   credential-bearing, or otherwise unsupported URLs rather than guessing. If no
   candidate proves that it contains HEAD, do not invent a URL or demand
   republication: record the inconclusive publication evidence as a gap and
   request a verified source repository or publication context when needed.

   Classify every referenced task path before linking. A committed, unchanged
   blob may use the verified HEAD permalink. For staged, unstaged, mixed, or new
   content that is absent from or different at HEAD, identify the unpublished
   version with a repository-relative path, symbol when available, and snapshot
   hash instead; never link that path as though the HEAD blob represented the
   unpublished content. A committed baseline may still be linked when clearly
   labeled as baseline evidence.

   Any setup/fetch/link-resolution error or clarification request is a separate
   response, not a completed PR description.

   Preserve supported findings,
   uncertainty, missing evidence, and human decisions. Distinguish proposed
   adversarial tests from executed tests. Report defects and proposed fixes;
   this preparation request does not authorize implementation changes.

Do not modify implementation files, make unrelated changes, commit, push,
create or edit a GitHub PR, or publish reviews. Do not write a separate package
file unless the user asks.
