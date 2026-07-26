# strip-ansi-action

> **Strip ANSI escape sequences and Unicode homograph threats from PR files and comments — fast, safe, and security-aware.**
> **Auto-cleans LLM-polluted comments and detects echoback attack vectors.**

A GitHub Action that runs [`distill-strip-ansi`](https://github.com/belt/distill-strip-ansi) against pull request files and GitHub comments, strips terminal control sequences, and fails the workflow if echoback attack vectors are detected.

It covers two important use cases:

- **Cleaning LLM-polluted content** — LLMs frequently paste raw dev-tool output (with ANSI color codes) directly into PR descriptions and issue comments, turning readable text into `[0;32m✔[0m Built successfully`. This action auto-strips those sequences so comments stay readable.
- **Security protection** — Certain ANSI/VT sequences can cause terminals to echo data back into their own input stream, enabling keystroke injection or data exfiltration when a developer views CI output. This action detects and blocks those attack vectors.

It covers three surfaces in one action:

- **Changed files** — scans every file touched by a pull request.
- **PR comments** — scans (and optionally rewrites) PR discussion and review comments.
- **Issue comments** — scans (and optionally rewrites) comments on GitHub issues.

[![CI](https://github.com/knitli/strip-ansi-action/actions/workflows/ci.yml/badge.svg)](https://github.com/knitli/strip-ansi-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/MIT-brightgreen.svg)](https://opensource.org/licenses/MIT)
[![License: Apache-2.0](https://img.shields.io/badge/Apache%202.0-brightgreen.svg)](https://opensource.org/licenses/Apache-2.0)

---

## Quick Start

**Auto-clean LLM-polluted PR comments** (rewrites comments in place — requires `pull-requests: write`):

```yaml
on:
  pull_request_review_comment:
    types: [created, edited]
  issue_comment:
    types: [created, edited]

permissions:
  contents: read
  pull-requests: write   # needed to rewrite PR comment bodies (discussion + review)
  issues: write          # needed to rewrite issue comment bodies

jobs:
  clean-comments:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - name: Strip ANSI from comments
        uses: knitli/strip-ansi-action@v1
        with:
          clean-pr-comments: ${{ github.event_name == 'pull_request_review_comment' || (github.event_name == 'issue_comment' && github.event.issue.pull_request) }}
          clean-issue-comments: ${{ github.event_name == 'issue_comment' && !github.event.issue.pull_request }}
          on-threat: strip   # rewrites the comment body in place
```

**Scan changed files in a PR:**

```yaml
- name: Scan changed files for ANSI threats
  uses: knitli/strip-ansi-action@v1
  with:
    files: ${{ steps.changed-files.outputs.all_changed_files }}
```

**Scan PR comments on every comment event:**

```yaml
- name: Scan PR comment for ANSI threats
  uses: knitli/strip-ansi-action@v1
  with:
    clean-pr-comments: true
    on-threat: warn
```

**Scan issue comments on every comment event:**

```yaml
- name: Scan issue comment for ANSI threats
  uses: knitli/strip-ansi-action@v1
  with:
    clean-issue-comments: true
    on-threat: warn
```

The action installs the `strip-ansi` binary, scans the requested surfaces, and fails the job (or warns/strips, depending on `on-threat`) when an echoback attack vector is found.

> **Want everything in one file?** See [Full Protection Workflow](#full-protection-workflow) below for a copy-paste workflow that covers all three surfaces and all relevant event types.

---

## Cleaning LLM-Polluted PRs & Issues

LLMs frequently copy-paste raw terminal output — build logs, test runners, linters — directly into PR descriptions and issue comments. The resulting ANSI color codes clutter comment bodies with noise like `[0;32m✔[0m Built in 2.3s` or `←[31mError←[0m: type mismatch`.

This action solves that automatically: set `on-threat: strip` and it will silently rewrite polluted comments via the GitHub API as soon as they are created or edited.

### Required permissions

| What you want to do | Permissions required |
|---|---|
| Read and scan PR comments only | `pull-requests: read` and `issues: read` |
| Auto-clean (rewrite) PR comments | `pull-requests: write` and `issues: write` |
| Read and scan issue comments only | `issues: read` |
| Auto-clean (rewrite) issue comments | `issues: write` |

> **Note:** The default `github.token` often has `read` access on both surfaces, but that can be restricted by repository, organization, or workflow `permissions` settings. For detection-only workflows, explicitly set `pull-requests: read` and/or `issues: read` to ensure predictable access. You only need `write` permissions when you want the action to rewrite comment bodies with `on-threat: strip`.

### Copy-paste workflow: auto-clean every new or edited comment

Save this as `.github/workflows/clean-ansi-comments.yml`:

```yaml
name: Clean ANSI from comments

on:
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]
  pull_request_review:
    types: [submitted, edited]

# Grant write access so the action can rewrite polluted comment bodies.
# If you only want to detect (not fix) pollution, change both to 'read'.
permissions:
  contents: read
  issues: write          # rewrite issue comment bodies
  pull-requests: write   # rewrite PR comment bodies

jobs:
  clean-comments:
    name: Strip ANSI from comment
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - name: Strip ANSI from comment
        id: clean
        uses: knitli/strip-ansi-action@v1
        with:
          clean-pr-comments: >-
            ${{ github.event_name == 'pull_request_review_comment' ||
                github.event_name == 'pull_request_review' ||
                (github.event_name == 'issue_comment' && github.event.issue.pull_request != null) }}
          clean-issue-comments: >-
            ${{ github.event_name == 'issue_comment' &&
                github.event.issue.pull_request == null }}
          on-threat: strip   # silently rewrites the comment body in place

      - name: Report
        if: steps.clean.outputs.comment-threat-detected == 'true'
        run: |
          echo "Cleaned ANSI from these comments:"
          echo "${{ steps.clean.outputs.comments-with-threats }}"
```

**How it behaves:**

| Event | Comments cleaned |
|---|---|
| `issue_comment` on a PR | PR discussion comments |
| `issue_comment` on an issue | Issue comments |
| `pull_request_review_comment` | PR review (inline) comments |
| `pull_request_review` | PR review submission comments |

### If you only want to detect, not auto-fix

Use `on-threat: warn` and downgrade permissions to read-only:

```yaml
permissions:
  contents: read
  issues: read
  pull-requests: read
```

```yaml
      - uses: knitli/strip-ansi-action@v1
        with:
          clean-pr-comments: true
          clean-issue-comments: true
          on-threat: warn   # logs warnings; does NOT rewrite comment bodies
```

---

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `files` | No | _(empty)_ | Newline- or space-separated list of file paths to scan. Typically the output of [tj-actions/changed-files](https://github.com/tj-actions/changed-files). Leave empty when only scanning PR/Issue comments. |
| `on-threat` | No | `fail` | What to do when a threat is detected: `fail`, `strip`, or `warn`. See [Threat handling](#threat-handling) below. |
| `preset` | No | `sanitize` | ANSI filter preset. One of `dumb`, `color`, `sanitize`, `tmux`, `xterm`, `full`. |
| `unicode-map` | No | _(reserved)_ | Reserved for a future release of `distill-strip-ansi`. Has no effect with the current version. |
| `no-unicode-map` | No | _(reserved)_ | Reserved for a future release of `distill-strip-ansi`. Has no effect with the current version. |
| `version` | No | `0.6.1` | Version of `distill-strip-ansi` to install. |
| `clean-pr-comments` | No | `false` | When `true`, fetches and scans all PR comments (discussion + review) for threats. See [Cleaning PR & Issue comments](#cleaning-pr--issue-comments). |
| `clean-issue-comments` | No | `false` | When `true`, fetches and scans all issue comments for threats. See [Cleaning PR & Issue comments](#cleaning-pr--issue-comments). |
| `scan-event-payload` | No | `false` | When `true`, scans the title, body, comment body and review body carried by the webhook event payload. Needs no token and no permissions. Read-only. See [Scanning the event payload](#scanning-the-event-payload). |
| `github-token` | No | `github.token` | Token used to read (and write, when `on-threat=strip`) comments. Defaults to the built-in `github.token`. Not used by `scan-event-payload`. |

## Outputs

| Output | Description |
|---|---|
| `results` | JSON array — `[{"file":"…","status":"clean\|stripped\|threat","output":"…"}]` |
| `threat-detected` | `"true"` if any file contained an echoback attack vector, `"false"` otherwise. |
| `files-with-threats` | Newline-separated list of file paths that contained threats. |
| `comment-results` | JSON array — `[{"id":"…","type":"pr_comment\|review_comment\|issue_comment","url":"…","status":"clean\|stripped\|threat","output":"…"}]` (populated when `clean-pr-comments` or `clean-issue-comments` is `true`) |
| `comment-threat-detected` | `"true"` if any comment contained an echoback attack vector, `"false"` otherwise. |
| `comments-with-threats` | Newline-separated list of comment HTML URLs that contained threats. |
| `payload-results` | JSON array — `[{"id":"<payload field path>","type":"payload_field","url":"…","status":"clean\|stripped\|threat","output":"…"}]` (populated when `scan-event-payload` is `true`). `id` is the field's literal path, e.g. `issue.body`. |
| `payload-threat-detected` | `"true"` if any payload field contained an echoback attack vector, `"false"` otherwise. |
| `payload-with-threats` | Newline-separated list of payload field paths that contained threats, e.g. `issue.body`. |

### Reading `status` and `output`

`status` describes what the scan found, per unit of text:

| Status | Meaning |
|---|---|
| `clean` | The chosen preset would leave this content unchanged. |
| `stripped` | The chosen preset would alter this content. |
| `threat` | An echoback attack vector was detected. |

`stripped` is preset-relative, not a bare "contains an escape sequence": `sanitize`
deliberately keeps SGR colour, so a comment full of build-log colour is `clean`
under `sanitize` and `stripped` under `dumb`. Read it as _would this preset change
it_, which is the question worth answering.

`output` carries content only when `on-threat=strip`. In `fail` and `warn` modes
`strip-ansi` runs as a pure check and emits nothing at all, so `output` is `""` —
including for clean content.

---

## Usage Examples

### Scan all PR-changed files and fail on threat

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - name: Get changed files
        id: changed-files
        uses: tj-actions/changed-files@v47

      - name: Strip ANSI threats
        uses: knitli/strip-ansi-action@v1
        with:
          files: ${{ steps.changed-files.outputs.all_changed_files }}
          on-threat: fail
          preset: sanitize
```

### Strip threats silently and use the cleaned output downstream

```yaml
      - name: Strip ANSI threats
        id: strip
        uses: knitli/strip-ansi-action@v1
        with:
          files: ${{ steps.changed-files.outputs.all_changed_files }}
          on-threat: strip
          preset: dumb

      - name: Check if threats were found
        run: echo "Threats present: ${{ steps.strip.outputs.threat-detected }}"
```


### Unicode normalization

Unicode normalization (homograph detection) will be configurable via `unicode-map` and `no-unicode-map` inputs in a future release of `distill-strip-ansi`. These inputs are accepted by the action today but have no effect with the current binary version.

---

## Full Protection Workflow

Copy this workflow into `.github/workflows/ansi-protection.yml` to enable full ANSI and Unicode threat scanning across all three surfaces — changed PR files, PR comments, and issue comments — in a single file.

```yaml
name: ANSI & Unicode Threat Protection

on:
  pull_request:
    types: [opened, synchronize, reopened]
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]
  pull_request_review:
    types: [submitted, edited]

permissions:
  contents: read
  issues: read
  pull-requests: read
  # If you set on-threat to 'strip', add the write permissions needed for
  # the comment surfaces you enable:
  # - clean-issue-comments: issues: write
  # - clean-pr-comments: issues: write and pull-requests: write
  #   (to rewrite both PR discussion comments and PR review comments)

jobs:
  scan:
    name: Scan for ANSI/Unicode threats
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v6

      # Only needed for pull_request events; skipped automatically on comment events.
      - name: Get changed files
        id: changed-files
        if: github.event_name == 'pull_request'
        uses: tj-actions/changed-files@v47

      - name: Scan for ANSI/Unicode threats
        id: scan
        uses: knitli/strip-ansi-action@v1
        with:
          # Scan changed files on pull_request events; empty on comment events (no-op).
          files: ${{ steps.changed-files.outputs.all_changed_files }}

          # Scan PR discussion + review comments on PR events, including
          # issue_comment events when the comment belongs to a pull request.
          clean-pr-comments: >-
            ${{ github.event_name == 'pull_request' ||
                github.event_name == 'pull_request_review_comment' ||
                github.event_name == 'pull_request_review' ||
                (github.event_name == 'issue_comment' && github.event.issue.pull_request) }}

          # Scan issue comments only for real issues, not PR issue_comment events.
          clean-issue-comments: >-
            ${{ github.event_name == 'issue_comment' &&
                github.event.issue.pull_request == null }}

          # Change to 'fail' to block on threat, or 'strip' to auto-clean comment bodies.
          on-threat: warn
          preset: sanitize

      - name: Report
        if: always()
        run: |
          echo "File threats:    ${{ steps.scan.outputs.threat-detected }}"
          echo "Comment threats: ${{ steps.scan.outputs.comment-threat-detected }}"
          if [ "${{ steps.scan.outputs.threat-detected }}" = "true" ]; then
            echo "Files with threats:"
            echo "${{ steps.scan.outputs.files-with-threats }}"
          fi
          if [ "${{ steps.scan.outputs.comment-threat-detected }}" = "true" ]; then
            echo "Comments with threats:"
            echo "${{ steps.scan.outputs.comments-with-threats }}"
          fi
```

**How event routing works:**

| Trigger event | Files scanned | PR comments scanned | Issue comments scanned |
|---|---|---|---|
| `pull_request` | ✅ Changed files | ✅ All PR comments | — |
| `pull_request_review_comment` | — | ✅ All PR comments | — |
| `pull_request_review` | — | ✅ All PR comments | — |
| `issue_comment` on a PR | — | ✅ All PR comments | — |
| `issue_comment` on an issue | — | — | ✅ All issue comments |

To auto-clean threats instead of warning, set `on-threat: strip` and upgrade the permissions to `pull-requests: write` and/or `issues: write`.

---

## Cleaning PR & Issue Comments

Set `clean-pr-comments: true` or `clean-issue-comments: true` to scan (and optionally strip threats from) GitHub PR and Issue comments.

### How it works

- **`clean-pr-comments: true`** — fetches every discussion comment and every review comment on the pull request that triggered the workflow and scans each body through `strip-ansi`.
- **`clean-issue-comments: true`** — fetches every comment on the issue that triggered the workflow and scans each body through `strip-ansi`.
- The same `on-threat` value controls what happens when a threat is found:
  - `fail` — emits `::error::` annotations and fails the job.
  - `warn` — emits `::warning::` annotations; the job continues.
  - `strip` — **rewrites the comment body** via the GitHub API to remove the threat sequences; the job continues.

### Required permissions

| Use case | Permission needed |
|---|---|
| Scan PR comments (read-only) | `pull-requests: read` |
| Strip threats from PR comments | `pull-requests: write` |
| Scan Issue comments (read-only) | `issues: read` |
| Strip threats from Issue comments | `issues: write` |

The default `github.token` already has these permissions when the workflow runs in the same repository.

### Example: scan PR comments and fail on threat

```yaml
jobs:
  scan-pr-comments:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: read
    steps:
      - uses: actions/checkout@v6

      - name: Scan PR comments for threats
        uses: knitli/strip-ansi-action@v1
        with:
          clean-pr-comments: true
          on-threat: fail
```

### Example: strip threats from PR comments and files together

```yaml
jobs:
  strip-threats:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v6

      - name: Get changed files
        id: changed-files
        uses: tj-actions/changed-files@v47

      - name: Strip ANSI threats from files and PR comments
        id: strip
        uses: knitli/strip-ansi-action@v1
        with:
          files: ${{ steps.changed-files.outputs.all_changed_files }}
          clean-pr-comments: true
          on-threat: strip

      - name: Report
        run: |
          echo "File threats: ${{ steps.strip.outputs.threat-detected }}"
          echo "Comment threats: ${{ steps.strip.outputs.comment-threat-detected }}"
```

### Example: scan Issue comments only

```yaml
on:
  issues:
    types: [opened, edited]

jobs:
  scan-issue:
    runs-on: ubuntu-latest
    permissions:
      issues: read
    steps:
      - uses: actions/checkout@v6

      - name: Scan issue comments for threats
        uses: knitli/strip-ansi-action@v1
        with:
          clean-issue-comments: true
          on-threat: warn
```

### Per-comment event workflow (recommended for ongoing protection)

For continuous protection with minimal redundant work, trigger the action on **individual comment events** rather than scanning all comments in bulk every time. This fires only when a comment is created or edited, so it processes only the single comment that just changed.

See [`tests/comment-events.yml`](tests/comment-events.yml) for a ready-to-copy workflow, or use this minimal version:

```yaml
on:
  issue_comment:
    types: [created, edited]
  pull_request_review_comment:
    types: [created, edited]

permissions:
  contents: read
  issues: read
  pull-requests: read

jobs:
  scan-comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: knitli/strip-ansi-action@v1
        with:
          clean-pr-comments: ${{ github.event_name == 'pull_request_review_comment' }}
          clean-issue-comments: ${{ github.event_name == 'issue_comment' }}
          on-threat: warn
```

---

## Scanning the Event Payload

`scan-event-payload: true` scans the untrusted text GitHub delivers in the webhook
payload itself:

| Payload field | Present on |
|---|---|
| `issue.title`, `issue.body` | `issues`, `issue_comment` |
| `pull_request.title`, `pull_request.body` | `pull_request`, `pull_request_review`, `pull_request_review_comment` |
| `comment.body` | `issue_comment`, `pull_request_review_comment` |
| `review.body` | `pull_request_review` |

Each is reported under its literal payload path. On an `issue_comment` event fired
from a pull request, GitHub exposes the pull request through `issue`, so `issue.body`
there **is** the pull request's body; the path is not relabelled, because the point
is to describe where the bytes came from.

It reads `GITHUB_EVENT_PATH`, a file the runner already has. So it needs **no token
and no `permissions:` grant**, and cannot fail on a rate limit or a 403.

If the payload cannot be read, the step **fails** rather than reporting a clean
scan. Reporting success without having scanned anything is the one outcome a gate
must never produce, so an unreadable input takes the job down with it.

### Why the payload and not the API

Scan the payload whenever the thing you are protecting reads the payload.

The payload is an immutable snapshot taken when the workflow was triggered. Nothing
an author does afterwards changes it. A live API fetch has no such property, and the
gap between the two is exploitable: trigger on hostile text, edit it clean, and a
scan that re-fetches the thread sees the sanitised version and passes — while the
consumer still reads the hostile original out of the payload.

This is not hypothetical. [`anthropics/claude-code-action`](https://github.com/anthropics/claude-code-action)
reads the trigger comment from `context.payload.comment.body` and the issue or PR
body from `payload.issue.body`, deliberately, as its own defence against an author
editing content after the trigger. Anything gating that action has to scan the same
snapshot or it is not gating the same text.

### This surface is read-only

The payload cannot be rewritten, so `on-threat=strip` has nothing to strip. A threat
found in a payload field is **reported, never repaired**, whatever `on-threat` says:

| `on-threat` | Payload behaviour |
|---|---|
| `fail` | `::error::` annotation, step fails. **Use this to gate.** |
| `warn` | `::warning::` annotation, step succeeds. |
| `strip` | `::warning::` annotation saying the payload is immutable, step succeeds — the threat still reaches whatever reads the payload. |

### Example: block an agent on hostile input

A `needs:`-ordered gate is a precondition, so it composes with a downstream consumer
regardless of whether that consumer reads the payload or the API. Note that the gate
job holds no write scope at all:

```yaml
jobs:
  gate:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - uses: knitli/strip-ansi-action@v1
        with:
          scan-event-payload: true
          on-threat: fail

  agent:
    needs: gate        # skipped when the gate fails
    runs-on: ubuntu-latest
    steps:
      - run: echo "only reached for input that passed the scan"
```

---

## Threat Handling

The `on-threat` input controls what happens when the `strip-ansi` binary detects an **echoback attack vector** (exit code 77):

| Value | Behavior |
|---|---|
| `fail` _(default)_ | Emit `::error::` annotations for each offending file, then fail the step. |
| `strip` | Remove the threat sequences from the output; set `threat-detected=true`; continue. |
| `warn` | Emit `::warning::` annotations; set `threat-detected=true`; step succeeds. |

`strip` removes **threat** sequences. It does not apply the preset's ordinary
filtering to a comment it rewrites, and it cannot touch the event payload at all —
see [Scanning the event payload](#scanning-the-event-payload).

---

## ANSI Presets

| Preset | What survives |
|---|---|
| `dumb` | Nothing — strip everything. |
| `color` | SGR colors and styles only. |
| `sanitize` _(default)_ | Safe sequences (titles, hyperlinks). Echoback vectors are stripped. |
| `tmux` | All CSI and Fe sequences. |
| `xterm` | All OSC sequences. |
| `full` | Everything passes through unchanged. |

---

## Unicode Normalization

By default, the action enables the `@ascii-normalize` built-in set, which defends against **homograph attacks** — visually identical characters used to evade filters or deceive readers:

- **Fullwidth ASCII** (`Ａdmin` → `Admin`)
- **Math Bold Latin** (`𝐇𝐞𝐥𝐥𝐨` → `Hello`)
- **Enclosed Circled Letters** (`Ⓗⓔⓛⓛⓞ` → `Hello`)
- **Superscript/Subscript digits and operators**

Disable normalization selectively with `no-unicode-map`:

```yaml
no-unicode-map: 'fullwidth-ascii'   # disable only fullwidth
no-unicode-map: '@ascii-normalize'  # disable all defaults
```

Enable additional shipped mapping sets with `unicode-map`:

```yaml
unicode-map: '@japanese'   # add halfwidth-katakana, enclosed-cjk, cjk-compat
unicode-map: '@all'        # enable all shipped TOML files
```

---

## Security Notes

### What is an echoback attack vector?

Certain ANSI/VT terminal escape sequences cause the terminal emulator to **echo data back** into its own input stream. Attackers embed these sequences in CI log files, PR diffs, or user-generated content — when a developer views the output in a terminal, the sequence fires and can inject keystrokes, exfiltrate data, or cause commands to execute.

Classic examples:
- `ESC[6n` — Device Status Report (cursor position request): terminal responds with `ESC[row;colR` into stdin.
- `ESC[5n` — Device Status Report (device status): terminal echoes its status.

These sequences in a CI log file are **never legitimate**. The `sanitize` preset strips them automatically; `--check-threats` (always enabled by this action) exits with code 77 when any are found.

### Prompt Attacks

`distill-strip-ansi` protects against two kinds of prompt attacks -- one by default and one as configured by `strip-ansi-action`:

- Invisible ANSI. Uses ANSI hidden characters to send a complete prompt instruction to any LLM that reads it. The text looks completely innocuous otherwise, and prompts can be very long and detailed. `distill-strip-ansi` protects against these by default.
- Homograph attacks. Similarly use special unicode characters to evade filters and instruct llms to take an unwanted action. As discussed above, we turn the option on that blocks these by default.

### Supply-chain safety

- **Pin to a SHA** in security-sensitive workflows: `uses: knitli/strip-ansi-action@<sha>`
- The action **never transmits file contents** to external services.
- The `distill-strip-ansi` binary is verified against its published SHA-256 checksum after download.
- Temporary files are written to `$RUNNER_TEMP`, not to the repository working directory.
- All shell inputs are quoted; `eval` is never used.

---

## How It Works

1. **Install** — Downloads the `strip-ansi` binary from the `belt/distill-strip-ansi` GitHub release (falls back to `cargo install`, then Homebrew). Cached per runner OS, arch, and version.
2. **Scan** — For each file, runs `strip-ansi --check-threats --preset=... < file > stripped`, adding `--on-threat=strip` only when `on-threat=strip`.
3. **Report** — Collects per-file status (`clean`, `stripped`, or `threat`) into a JSON array and writes all outputs to `$GITHUB_OUTPUT`.
4. **Gate** — If `on-threat=fail` and any threat was detected, the action emits error annotations and exits non-zero.

---

## License

You pick: [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-Apache-2.0) — © 2026 Knitli Inc.
