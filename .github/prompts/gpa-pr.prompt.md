---
name: gpa-pr
description: "Prepare, review, and, when authorized and authenticated, create or update an evidence-backed GuestProxyAgent PR."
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

   Existing-PR file links must use GitHub's changes-page diff anchor:
   `https://github.com/<base-owner>/<base-repo>/pull/<number>/changes#diff-<path-sha256>`.
   Compute `<path-sha256>` as the lowercase hexadecimal SHA-256 of the exact
   repository path encoded as UTF-8, with forward slashes and no leading `./`.
   Use this form only for committed files represented by the PR's published
   head. A symbol link may append a line anchor only after the diff anchor when
   the generated target is known to GitHub.

   Before an existing PR is identified, and after a failed or unavailable
   publication step, committed files may use absolute HTTPS GitHub blob
   permalinks pinned to the assessed HEAD:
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

   Resolve or create the PR after final evidence preparation and before emitting
   the final description. Invocation of `/gpa-pr` authorizes exact,
   non-interactive GitHub PR creation or update for the verified current
   branch, but does not authorize commits, pushes, branch changes, comments,
   reviews, or review-thread resolution. Never run `gh auth login` automatically.

   Check `gh` availability and run
   `gh auth status --hostname github.com` when available. If `gh` is unavailable
   or unauthenticated, do not attempt publication. Return the
   final title/body blocks and these exact recovery commands:

   ```powershell
   gh auth login --hostname github.com --git-protocol https --web
   gh auth status --hostname github.com
   ```

   Do not ask the user to paste a token or device code into chat, and do not
   treat missing authentication as a review or validation failure.

   When authenticated, normalize the comparison/base repository and the
   published head repository explicitly. Require the branch's tracking remote
   branch to be a supported GitHub remote whose advertised tip exactly equals
   the assessed committed HEAD; if it does not, stop publication and return the
   title/body plus an explicit unpublished-head gap. Do not push or prompt to
   choose a repository. Disable interactive prompting for every `gh` mutation.

   Find exactly one open PR matching the normalized base repository, base
   branch, head owner, and head branch. If an existing PR is uniquely identified,
   inspect its URL, title, body, and update timestamp before modification.
   Preserve useful author content that is not part of the generated eight-section
   proof package. Resolve the authenticated `gh` login and the PR `author.login`.
   When they match exactly, invocation of `/gpa-pr` opts the PR author into
   replacing the generated PR title and summary for that PR. In this owner-only
   path, `gh pr edit` may replace the PR title/body without a conditional API
   precondition after all checks below pass. This exception is intentionally
   limited to the PR's authenticated author; an exact-owner mismatch requires a
   verified conditional operation or a manual update instead.

   If the active login is not the exact PR author and no conditional operation
   is available and verified, leave the PR unchanged and return the PR URL with
   the copy-ready title/body plus the exact manual-update recommendation. Also
   stop when the task contains unpublished task-owned content: all assessed
   files in this PR-publication path must match the published HEAD, while
   unrelated dirty work remains excluded.

   Before any permitted mutation, revalidate the exact published head, PR
   identity, title, body, and update timestamp immediately before submission
   and abort on any mismatch. For an exact-owner direct update, explicitly
   replace the generated title and summary with the reviewed package after those
   immediate checks. Preserve useful non-generated author content only where its
   ownership can be identified unambiguously; if the generated-package boundary
   is not clear, replace the complete PR title/body only because the authenticated
   PR author opted into the `/gpa-pr` override. For a conditional non-owner
   update, replace only the managed eight-section proof package where possible.
   Re-read the PR after the operation and verify its resulting title/body.
   Report a precondition failure or post-mutation mismatch as a concurrent/partial
   state, never as complete publication.

   If no matching PR exists, create one with an explicitly specified base
   repository, base branch, head owner/head branch, title, and a complete
   verified body using pinned blob permalinks. Store that body in a temporary
   file outside the repository. Do not run interactive `gh pr create`. Since
   creation has no existing body to overwrite, it may proceed after all exact
   identity, published-head, and unique-open-PR gates pass.

   After creation, upgrading committed-file links to that PR's
   `/changes#diff-...` anchors is optional enhancement, not a prerequisite for a
   complete PR. Perform that upgrade only through an explicitly verified
   conditional operation with the safeguards above. Otherwise retain the complete
   blob-link body and report that PR-diff anchor generation was skipped rather
   than issuing an unsafe post-create body overwrite. Re-read and verify the
   created PR in either case.

   Store temporary title/body files only in an explicitly scoped temporary or
   session directory and remove them after the operation. Report the authenticated
   repository/PR identity, resulting URL, and exact success or failure state.

   Any setup, fetch, authentication, identity, concurrency, link-resolution, or
   publication error or clarification request is a separate response from a
   successfully updated PR. Still return the copy-ready title/body blocks unless
   the evidence package itself cannot be completed.

   Preserve supported findings,
   uncertainty, missing evidence, and human decisions. Distinguish proposed
   adversarial tests from executed tests. Report defects and proposed fixes;
   this preparation request does not authorize implementation changes.

Do not modify implementation files, make unrelated changes, commit, push,
authenticate interactively, publish reviews/comments, resolve review threads,
approve, or merge. Creating or updating the single verified PR above is the only
authorized GitHub publication side effect. Do not write a separate package file
unless the user asks.
