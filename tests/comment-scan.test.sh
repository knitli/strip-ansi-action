#!/usr/bin/env bash
# comment-scan.test.sh — Behavioural tests for the comment surface.
#
# The comment path talks to the GitHub API, so this drives it against a stub curl
# placed ahead of the real one on PATH. That stub is what makes the important
# assertion possible: that on-threat=strip PATCHes a comment with the
# threat-stripped body and never with an empty one.
#
# Requires the real strip-ansi binary on PATH — run this after a step that has
# invoked the action, which installs it and adds it to the path.
#
# Usage: tests/comment-scan.test.sh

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

fail() {
	echo "  FAIL: $*"
	FAIL=$((FAIL + 1))
}

pass() {
	echo "  ok: $*"
	PASS=$((PASS + 1))
}

# ---------------------------------------------------------------------------
# Stub curl
# ---------------------------------------------------------------------------
# GET  -> writes ${STUB_COMMENTS_JSON} for page 1 and [] for later pages, so the
#         script's pagination loop terminates.
# PATCH-> appends the request body to ${STUB_PATCH_LOG} and succeeds.

STUB_DIR="${WORK}/stub-bin"
mkdir -p "${STUB_DIR}"

cat >"${STUB_DIR}/curl" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail

method="GET"
out=""
data=""
url=""
prev=""
for arg in "$@"; do
	case "${prev}" in
	--request) method="${arg}" ;;
	--output) out="${arg}" ;;
	--data) data="${arg}" ;;
	esac
	case "${arg}" in
	http*) url="${arg}" ;;
	esac
	prev="${arg}"
done

if [ "${method}" = "PATCH" ]; then
	printf '%s\n' "${data}" >>"${STUB_PATCH_LOG}"
	exit 0
fi

# Only the pulls endpoint should ever be asked for review comments; keep the
# fixture on the issues endpoint so the two are distinguishable in assertions.
case "${url}" in
*"page=1"*)
	case "${url}" in
	*/pulls/*) printf '[]' >"${out}" ;;
	*) cat "${STUB_COMMENTS_JSON}" >"${out}" ;;
	esac
	;;
*) printf '[]' >"${out}" ;;
esac
exit 0
STUB
chmod +x "${STUB_DIR}/curl"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Build a comments JSON array. Arguments are `id=source` pairs, where source is
# either `@<fixture-name>` or inline text.
make_comments() {
	local out="$1"
	shift
	"${PYTHON}" - "${out}" "${FIXTURES}" "$@" <<'PYEOF'
import sys, json, os

out, fixtures = sys.argv[1], sys.argv[2]
comments = []
for pair in sys.argv[3:]:
    cid, _, source = pair.partition('=')
    if source.startswith('@'):
        with open(os.path.join(fixtures, source[1:]), 'rb') as f:
            body = f.read().decode('utf-8')
    else:
        body = source
    comments.append({
        'id': int(cid),
        'body': body,
        'html_url': 'https://example.invalid/comment/' + cid,
    })

with open(out, 'w', encoding='utf-8') as f:
    json.dump(comments, f)
PYEOF
}

run_scan() {
	local comments_json="$1" on_threat="$2" preset="${3:-sanitize}"
	local out_file="${WORK}/github-output-$$-${RANDOM}.txt"
	: >"${out_file}"
	: >"${WORK}/patch-log.txt"

	# An issue_comment event on a real issue, so the script takes the issue path.
	"${PYTHON}" -c "
import json, sys
json.dump({'issue': {'number': 7, 'html_url': 'https://example.invalid/issues/7'}}, open(sys.argv[1], 'w'))
" "${WORK}/event.json"

	PATH="${STUB_DIR}:${PATH}" \
		STUB_COMMENTS_JSON="${comments_json}" \
		STUB_PATCH_LOG="${WORK}/patch-log.txt" \
		INPUT_GITHUB_TOKEN="stub-token" \
		INPUT_CLEAN_PR_COMMENTS="false" \
		INPUT_CLEAN_ISSUE_COMMENTS="true" \
		INPUT_SCAN_EVENT_PAYLOAD="false" \
		INPUT_ON_THREAT="${on_threat}" \
		INPUT_PRESET="${preset}" \
		GITHUB_REPOSITORY="example/repo" \
		GITHUB_EVENT_PATH="${WORK}/event.json" \
		GITHUB_OUTPUT="${out_file}" \
		RUNNER_TEMP="${WORK}" \
		bash "${TARGET}" >"${WORK}/last-log.txt" 2>&1
	echo "$?" >"${WORK}/last-exit.txt"

	"${PYTHON}" - "${out_file}" <<'PYEOF'
import sys, re

with open(sys.argv[1], encoding='utf-8') as f:
    lines = f.read().split('\n')

i = 0
while i < len(lines):
    m = re.match(r'^([a-z-]+)<<(\S+)$', lines[i])
    if m:
        key, delim = m.group(1), m.group(2)
        body = []
        i += 1
        while i < len(lines) and lines[i] != delim:
            body.append(lines[i])
            i += 1
        print(key + '\t' + ' '.join(x for x in body if x))
    elif '=' in lines[i]:
        key, _, value = lines[i].partition('=')
        print(key + '\t' + value)
    i += 1
PYEOF
}

out_val() {
	printf '%s\n' "${SCAN_OUTPUT}" | awk -F'\t' -v k="$1" '$1 == k { print $2; exit }'
}

expect_out() {
	local key="$1" want="$2" got
	got="$(out_val "${key}")"
	if [ "${got}" = "${want}" ]; then
		pass "${key} = ${want}"
	else
		fail "${key}: want '${want}', got '${got}'"
	fi
}

expect_results() {
	local expr="$1" desc="$2" json
	json="$(out_val "comment-results")"
	if RESULTS="${json}" EXPR="${expr}" "${PYTHON}" -c '
import os, json, sys
r = json.loads(os.environ["RESULTS"])
ok = eval(os.environ["EXPR"])
if not ok:
    print("      actual comment-results: " + json.dumps(r), file=sys.stderr)
sys.exit(0 if ok else 1)
'; then
		pass "${desc}"
	else
		fail "${desc}  [expr: ${expr}]"
	fi
}

# Assert over the PATCH bodies the stub recorded, with the decoded list bound
# as `p` (each element is the string that would have been written).
expect_patches() {
	local expr="$1" desc="$2"
	if LOG="${WORK}/patch-log.txt" EXPR="${expr}" "${PYTHON}" -c '
import os, json, sys
p = []
with open(os.environ["LOG"], encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line:
            p.append(json.loads(line)["body"])
ok = eval(os.environ["EXPR"])
if not ok:
    print("      actual PATCH bodies: " + json.dumps(p), file=sys.stderr)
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

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

echo "1. clean comments under sanitize"
make_comments "${WORK}/c1.json" "101=@clean.txt" "102=Just plain text"
SCAN_OUTPUT="$(run_scan "${WORK}/c1.json" fail)"
expect_exit 0
expect_out comment-threat-detected false
expect_out comments-with-threats ""
expect_results 'len(r) == 2 and all(e["status"] == "clean" for e in r)' "both comments clean"
expect_results 'all(e["type"] == "issue_comment" for e in r)' "typed as issue_comment"
expect_patches 'p == []' "nothing rewritten in fail mode"

echo "2. threatening comment with on-threat=fail"
make_comments "${WORK}/c2.json" "201=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/c2.json" fail)"
expect_exit 0
expect_out comment-threat-detected true
expect_out comments-with-threats "https://example.invalid/comment/201"
expect_results 'r[0]["status"] == "threat" and r[0]["output"] == ""' "threat reported with no content leaked"
expect_patches 'p == []' "fail mode never rewrites"

echo "3. threatening comment with on-threat=strip rewrites it with real content"
# The regression that matters. --check-threats alone emits nothing, so a rewrite
# built on that pass would PATCH an empty body and destroy the comment.
make_comments "${WORK}/c3.json" "301=@threat.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/c3.json" strip)"
expect_exit 0
expect_out comment-threat-detected true
expect_patches 'len(p) == 1' "exactly one comment rewritten"
expect_patches 'p and p[0].strip() != ""' "the rewritten body is not empty"
expect_patches 'p and "Normal line before the threat." in p[0]' "surrounding text is preserved"
expect_patches 'p and "[6n" not in p[0]' "the echoback vector is gone"

echo "4. colourful comment is not rewritten just because a preset would filter it"
# strip mode removes threats; it does not apply the preset's ordinary filtering.
# The status reports what the preset would do, the rewrite reports what happened,
# and conflating them would claim a cleanup that never took place.
make_comments "${WORK}/c4.json" "401=@ansi_only.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/c4.json" strip dumb)"
expect_exit 0
expect_out comment-threat-detected false
expect_results 'r[0]["status"] == "stripped"' "status says dumb would alter it"
expect_patches 'p == []' "but no rewrite was issued, because no threat was removed"

echo "5. an unreadable comment list fails closed"
# Same reasoning as the payload case: reporting a clean scan without having
# scanned is the one outcome a gate must never produce.
printf 'not json at all' >"${WORK}/c-bad.json"
SCAN_OUTPUT="$(run_scan "${WORK}/c-bad.json" fail)"
if [ "$(cat "${WORK}/last-exit.txt")" -ne 0 ]; then
	pass "exit non-zero on an unreadable comment list"
else
	fail "unreadable comment list reported success; a gate must fail closed"
fi

echo "6. empty comment bodies are skipped, not scanned"
make_comments "${WORK}/c5.json" "501=" "502=@clean.txt"
SCAN_OUTPUT="$(run_scan "${WORK}/c5.json" fail)"
expect_exit 0
expect_results 'len(r) == 2 and all(e["status"] == "clean" for e in r)' "empty body recorded as clean"

# ---------------------------------------------------------------------------

echo
echo "comment-scan: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ] || exit 1
