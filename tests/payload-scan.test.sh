#!/usr/bin/env bash
# payload-scan.test.sh — Behavioural tests for the event-payload scan surface.
#
# Drives scripts/clean-comments.sh directly against synthetic webhook payloads,
# which is the only way to exercise the threat paths deterministically: the real
# GITHUB_EVENT_PATH in CI describes this very push or pull request, and its text
# is (hopefully) clean.
#
# Requires the real strip-ansi binary on PATH — run this after a step that has
# invoked the action, which installs it and adds it to the path. Stubbing the
# scanner would test this script's plumbing while asserting nothing about the
# classification it exists to perform.
#
# Usage: tests/payload-scan.test.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="${REPO_ROOT}/scripts/clean-comments.sh"
FIXTURES="${SCRIPT_DIR}/fixtures"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PASS=0
FAIL=0

if ! command -v strip-ansi >/dev/null 2>&1; then
	echo "FATAL: strip-ansi is not on PATH. Run the action once before this test." >&2
	exit 1
fi

PYTHON="python3"
command -v python3 >/dev/null 2>&1 || PYTHON="python"

# Recorded because the two things most likely to differ between runners are the
# bash version (macOS ships 3.2) and the Python version.
echo "harness: ${BASH_VERSION} / $(${PYTHON} -V 2>&1) / $(strip-ansi --version)"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

fail() {
	echo "  FAIL: $*"
	FAIL=$((FAIL + 1))
	# Dump the run's context on the first failure of each scan. Without this an
	# empty output looks identical whether the script wrote nothing, wrote
	# something unparseable, or died — and that difference is the whole diagnosis.
	if [ "${DUMPED:-}" != "$(cat "${WORK}/last-exit.txt" 2>/dev/null)-${FAIL}" ] && [ -f "${WORK}/last-output.txt" ]; then
		echo "      --- script exit: $(cat "${WORK}/last-exit.txt" 2>/dev/null) ---"
		echo "      --- raw GITHUB_OUTPUT ($(wc -c <"${WORK}/last-output.txt" | tr -d ' ') bytes) ---"
		sed 's/^/      | /' "${WORK}/last-output.txt" | head -20
		echo "      --- script log ---"
		sed 's/^/      | /' "${WORK}/last-log.txt" | head -30
		DUMPED="$(cat "${WORK}/last-exit.txt" 2>/dev/null)-${FAIL}"
	fi
}

pass() {
	echo "  ok: $*"
	PASS=$((PASS + 1))
}

# Build an event payload JSON. Arguments are `path=source` pairs, where path is a
# dotted payload path and source is either `@<fixture-name>` (the literal bytes
# of tests/fixtures/<fixture-name>) or plain inline text.
make_event() {
	local out="$1"
	shift
	"${PYTHON}" - "${out}" "${FIXTURES}" "$@" <<'PYEOF'
import sys, json, os

out, fixtures = sys.argv[1], sys.argv[2]
event = {}

for pair in sys.argv[3:]:
    path, _, source = pair.partition('=')
    if source.startswith('@'):
        with open(os.path.join(fixtures, source[1:]), 'rb') as f:
            value = f.read().decode('utf-8')
    else:
        value = source
    container, _, field = path.partition('.')
    node = event.setdefault(container, {'html_url': 'https://example.invalid/' + container})
    node[field] = value

with open(out, 'w', encoding='utf-8') as f:
    json.dump(event, f)
PYEOF
}

# Run the script over an event payload and echo `key<TAB>value` for every output.
# Multi-line (heredoc) outputs come back with newlines collapsed to spaces, which
# is enough for the list assertions here and keeps the harness line-oriented.
run_scan() {
	local event_file="$1" on_threat="$2" scan_payload="$3" preset="${4:-sanitize}"
	local out_file="${WORK}/github-output-$$-${RANDOM}.txt"
	: >"${out_file}"

	env -u GITHUB_REPOSITORY \
		INPUT_GITHUB_TOKEN="" \
		INPUT_CLEAN_PR_COMMENTS="false" \
		INPUT_CLEAN_ISSUE_COMMENTS="false" \
		INPUT_SCAN_EVENT_PAYLOAD="${scan_payload}" \
		INPUT_ON_THREAT="${on_threat}" \
		INPUT_PRESET="${preset}" \
		GITHUB_EVENT_PATH="${event_file}" \
		GITHUB_OUTPUT="${out_file}" \
		RUNNER_TEMP="${WORK}" \
		bash "${TARGET}" >"${WORK}/last-log.txt" 2>&1
	# run_scan is always called inside $( ), so these cannot be shell variables —
	# the assignment would happen in the subshell and never reach the assertions.
	echo "$?" >"${WORK}/last-exit.txt"
	cp "${out_file}" "${WORK}/last-output.txt"

	"${PYTHON}" - "${out_file}" <<'PYEOF'
import sys, re

with open(sys.argv[1], encoding='utf-8') as f:
    lines = f.read().split('\n')

i = 0
while i < len(lines):
    line = lines[i]
    m = re.match(r'^([a-z-]+)<<(\S+)$', line)
    if m:
        key, delim = m.group(1), m.group(2)
        body = []
        i += 1
        while i < len(lines) and lines[i] != delim:
            body.append(lines[i])
            i += 1
        print(key + '\t' + ' '.join(x for x in body if x))
    elif '=' in line:
        key, _, value = line.partition('=')
        print(key + '\t' + value)
    i += 1
PYEOF
}

# Pull one output value out of run_scan's output.
out_val() {
	local key="$1"
	printf '%s\n' "${SCAN_OUTPUT}" | awk -F'\t' -v k="${key}" '$1 == k { print $2; exit }'
}

# Assert an output equals an expected value.
expect_out() {
	local key="$1" want="$2"
	local got
	got="$(out_val "${key}")"
	if [ "${got}" = "${want}" ]; then
		pass "${key} = ${want}"
	else
		fail "${key}: want '${want}', got '${got}'"
	fi
}

# Assert over payload-results with a Python expression on the parsed list
# (bound as `r`), e.g. `[e["id"] for e in r] == ["issue.body"]`.
expect_results() {
	local expr="$1" desc="$2"
	local json
	json="$(out_val "payload-results")"
	if RESULTS="${json}" EXPR="${expr}" "${PYTHON}" -c '
import os, json, sys
r = json.loads(os.environ["RESULTS"])
ok = eval(os.environ["EXPR"])
if not ok:
    print("      actual payload-results: " + json.dumps(r, indent=None), file=sys.stderr)
sys.exit(0 if ok else 1)
'; then
		pass "${desc}"
	else
		fail "${desc}  [expr: ${expr}]"
	fi
}

expect_exit() {
	local want="$1" got
	got="$(cat "${WORK}/last-exit.txt")"
	if [ "${got}" -eq "${want}" ]; then
		pass "exit ${want}"
	else
		fail "exit: want ${want}, got ${got}; log: $(cat "${WORK}/last-log.txt")"
	fi
}

expect_log() {
	local needle="$1"
	if grep -qF -- "${needle}" "${WORK}/last-log.txt"; then
		pass "log contains '${needle}'"
	else
		fail "log missing '${needle}'; log: $(cat "${WORK}/last-log.txt")"
	fi
}

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

echo "1. issues/opened, clean title and body"
make_event "${WORK}/e1.json" "issue.title=A clean title" "issue.body=@clean.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e1.json" fail true)"
expect_exit 0
expect_out payload-threat-detected false
expect_out payload-with-threats ""
expect_results '[e["id"] for e in r] == ["issue.title", "issue.body"]' "scans issue.title and issue.body, in payload order"
expect_results 'all(e["status"] == "clean" for e in r)' "both fields clean"
expect_results 'all(e["type"] == "payload_field" for e in r)' "type is payload_field"

echo "2. issue_comment on a pull request, threat in the trigger comment"
# GitHub exposes a pull request through `issue` on issue_comment events, so
# issue.title/issue.body here are the pull request's — reported under their
# literal payload path, which is what a payload consumer reads.
make_event "${WORK}/e2.json" \
	"issue.title=PR title" "issue.body=@clean.txt" \
	"issue.pull_request=stub" "comment.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e2.json" fail true)"
expect_exit 0
expect_out payload-threat-detected true
expect_out payload-with-threats "comment.body"
expect_results '[e["id"] for e in r] == ["issue.title", "issue.body", "comment.body"]' "covers the PR body via issue.* plus comment.body"
expect_results 'next(e for e in r if e["id"] == "comment.body")["status"] == "threat"' "comment.body is a threat"
expect_results 'next(e for e in r if e["id"] == "comment.body")["output"] == ""' "threat carries no output content"

echo "3. pull_request/opened, threat in the body"
make_event "${WORK}/e3.json" "pull_request.title=Fine" "pull_request.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e3.json" fail true)"
expect_exit 0
expect_out payload-threat-detected true
expect_out payload-with-threats "pull_request.body"

echo "4. pull_request_review, threat in the review body"
make_event "${WORK}/e4.json" \
	"pull_request.title=Fine" "pull_request.body=@clean.txt" "review.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e4.json" fail true)"
expect_exit 0
expect_out payload-threat-detected true
expect_out payload-with-threats "review.body"

echo "5. ANSI sequences but no threat is never a threat, and the status follows the preset"
# "stripped" must mean "this preset would alter the text", not merely "an escape
# sequence is present" — sanitize deliberately passes SGR colour through, so a
# colourful body is clean under it and stripped under dumb. Asserting both is
# what distinguishes a correct probe from one that just detects ANSI.
make_event "${WORK}/e5.json" "issue.title=Colourful" "issue.body=@ansi_only.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e5.json" fail true sanitize)"
expect_exit 0
expect_out payload-threat-detected false
expect_results 'next(e for e in r if e["id"] == "issue.body")["status"] == "clean"' "SGR colour is clean under sanitize, which keeps it"

SCAN_OUTPUT="$(run_scan "${WORK}/e5.json" fail true dumb)"
expect_exit 0
expect_out payload-threat-detected false
expect_results 'next(e for e in r if e["id"] == "issue.body")["status"] == "stripped"' "the same body is stripped under dumb, which removes it"

echo "6. on-threat=strip cannot rewrite the payload and says so"
make_event "${WORK}/e6.json" "issue.title=Fine" "issue.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e6.json" strip true)"
expect_exit 0
expect_out payload-threat-detected true
expect_out payload-with-threats "issue.body"
expect_log "immutable"
expect_results 'next(e for e in r if e["id"] == "issue.body")["output"] == ""' "strip mode still reports no repaired content"

echo "7. payload-only scanning needs no token and no GITHUB_REPOSITORY"
# run_scan already unsets GITHUB_REPOSITORY and passes an empty token, so every
# case above covers this; assert the guard explicitly so a regression that
# re-broadens it is attributed here.
make_event "${WORK}/e7.json" "issue.title=T" "issue.body=@clean.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e7.json" fail true)"
expect_exit 0
expect_results 'len(r) == 2' "scan completed with no credentials"

echo "8. missing event payload warns and does not fail"
SCAN_OUTPUT="$(run_scan "${WORK}/does-not-exist.json" fail true)"
expect_exit 0
expect_out payload-threat-detected false
expect_log "no event payload is available"

echo "9. payload scanning off leaves the payload outputs empty"
make_event "${WORK}/e9.json" "issue.title=Fine" "issue.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e9.json" fail false)"
expect_exit 0
expect_out payload-threat-detected false
expect_out payload-results "[]"

echo "10. an unreadable payload fails closed"
# The failure this replaces was silent: on bash 3.2 the extractor could not be
# parsed at all, and the script reported a clean scan with exit 0. A gate that
# succeeds without having scanned anything is the one outcome that must not
# happen, so an extractor that cannot run has to take the job down with it.
printf 'not json at all' >"${WORK}/e-bad.json"
SCAN_OUTPUT="$(run_scan "${WORK}/e-bad.json" fail true)"
if [ "$(cat "${WORK}/last-exit.txt")" -ne 0 ]; then
	pass "exit non-zero on an unreadable payload"
else
	fail "unreadable payload reported success; a gate must fail closed"
fi
expect_log "Refusing to report a clean scan"

echo "11. comment outputs are unaffected when only the payload is scanned"
make_event "${WORK}/e10.json" "issue.title=Fine" "issue.body=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/e10.json" fail true)"
expect_out comment-results "[]"
expect_out comment-threat-detected false
expect_out payload-threat-detected true

# ---------------------------------------------------------------------------

echo
echo "payload-scan: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ] || exit 1
