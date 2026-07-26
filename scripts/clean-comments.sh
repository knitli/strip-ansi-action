#!/usr/bin/env bash
# clean-comments.sh — Scan the untrusted text of a PR/Issue thread.
#
# Two independent surfaces, each opt-in:
#
#   Comments (clean-pr-comments / clean-issue-comments) are fetched LIVE from
#   the API and can be rewritten in place when on-threat=strip.
#
#   Event-payload fields (scan-event-payload) are read from the webhook payload
#   on disk and are READ-ONLY. The payload is an immutable snapshot, so this
#   surface can only detect and report — see process_payload_fields.
#
# Environment variables consumed (all set from action.yml inputs):
#   INPUT_GITHUB_TOKEN          — GitHub API token (falls back to github.token)
#   INPUT_CLEAN_PR_COMMENTS     — true | false
#   INPUT_CLEAN_ISSUE_COMMENTS  — true | false
#   INPUT_SCAN_EVENT_PAYLOAD    — true | false
#   INPUT_ON_THREAT             — fail | strip | warn
#   INPUT_PRESET                — dumb | color | sanitize | tmux | xterm | full
#   GITHUB_REPOSITORY           — owner/repo
#   GITHUB_EVENT_PATH           — path to the event JSON file
#   GITHUB_API_URL              — base URL for the GitHub API
#
# Outputs written to $GITHUB_OUTPUT:
#   comment-results             — JSON array of {id, type, url, status, output}
#   comment-threat-detected     — true | false
#   comments-with-threats       — newline-separated list of comment URLs with threats
#   payload-results             — JSON array of {id, type, url, status, output},
#                                 where id is the payload field path
#   payload-threat-detected     — true | false
#   payload-with-threats        — newline-separated list of payload field paths

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ON_THREAT="${INPUT_ON_THREAT:-fail}"
PRESET="${INPUT_PRESET:-sanitize}"
GITHUB_TOKEN="${INPUT_GITHUB_TOKEN:-}"
CLEAN_PR_COMMENTS="${INPUT_CLEAN_PR_COMMENTS:-false}"
CLEAN_ISSUE_COMMENTS="${INPUT_CLEAN_ISSUE_COMMENTS:-false}"
SCAN_EVENT_PAYLOAD="${INPUT_SCAN_EVENT_PAYLOAD:-false}"

REPO="${GITHUB_REPOSITORY:-}"
API_URL="${GITHUB_API_URL:-https://api.github.com}"
EVENT_PATH="${GITHUB_EVENT_PATH:-}"

# Use RUNNER_TEMP when available; fall back to /tmp.
WORK_DIR="${RUNNER_TEMP:-/tmp}/strip-ansi-comments-$$"
mkdir -p "${WORK_DIR}"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Maximum bytes of comment content to include in the results JSON per comment.
MAX_OUTPUT_BYTES=51200

# Maximum total bytes for the entire comment-results JSON string.
MAX_RESULTS_BYTES=512000

# Detect a Python 3 interpreter.
if command -v python3 &>/dev/null; then
	PYTHON="python3"
elif command -v python &>/dev/null && python -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' 2>/dev/null; then
	PYTHON="python"
else
	echo "::error::strip-ansi-action requires Python 3 (python3 or python) but none was found on PATH." >&2
	exit 1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

log() { echo "[strip-ansi-comments] $*"; }

escape_annotation_property() {
	local s="$1"
	s="${s//'%'/'%25'}"
	s="${s//$'\r'/'%0D'}"
	s="${s//$'\n'/'%0A'}"
	s="${s//':'/'%3A'}"
	s="${s//','/'%2C'}"
	printf '%s' "${s}"
}

escape_annotation_message() {
	local s="$1"
	s="${s//'%'/'%25'}"
	s="${s//$'\r'/'%0D'}"
	s="${s//$'\n'/'%0A'}"
	printf '%s' "${s}"
}

json_string() {
	"${PYTHON}" -c "import sys, json; print(json.dumps(sys.argv[1]), end='')" "$1"
}

byte_len() {
	printf '%s' "$1" | LC_ALL=C wc -c | tr -d ' '
}

# Read a file and JSON-encode its contents, truncating at MAX_OUTPUT_BYTES.
json_file_content() {
	local path="$1"
	"${PYTHON}" - "${path}" "${MAX_OUTPUT_BYTES}" <<'PYEOF'
import sys, json
path, limit = sys.argv[1], int(sys.argv[2])
with open(path, 'rb') as f:
    data = f.read(limit)
text = data.decode('utf-8', errors='replace')
print(json.dumps(text), end='')
PYEOF
}

# Validate the on-threat input.
case "${ON_THREAT}" in
fail | strip | warn) ;;
*)
	echo "::error::Invalid on-threat value '$(escape_annotation_message "${ON_THREAT}")'. Must be fail, strip, or warn."
	exit 1
	;;
esac

# Validate the preset input.
case "${PRESET}" in
dumb | color | sanitize | tmux | xterm | full) ;;
*)
	echo "::error::Invalid preset '$(escape_annotation_message "${PRESET}")'. Must be one of: dumb, color, sanitize, tmux, xterm, full."
	exit 1
	;;
esac

# A token and a repo are needed only to reach the comments API. Scanning the
# event payload reads a file the runner already has, so it must stay usable with
# no token and no `permissions:` grant at all — that is much of its value as a
# pre-flight gate.
if [ "${CLEAN_PR_COMMENTS}" = "true" ] || [ "${CLEAN_ISSUE_COMMENTS}" = "true" ]; then
	if [ -z "${GITHUB_TOKEN}" ]; then
		echo "::error::github-token is required when clean-pr-comments or clean-issue-comments is enabled." >&2
		exit 1
	fi

	if [ -z "${REPO}" ]; then
		echo "::error::GITHUB_REPOSITORY is not set." >&2
		exit 1
	fi
fi

# Build the flag array for strip-ansi (same logic as run.sh).
build_flags() {
	FLAGS=()
	FLAGS+=("--preset" "${PRESET}")
	FLAGS+=("--check-threats")

	if [ "${ON_THREAT}" = "strip" ]; then
		FLAGS+=("--on-threat=strip")
	fi

	# Extra passes used only to tell "clean" from "stripped" — see detect_stripped.
	CHECK_FLAGS=("--preset" "${PRESET}" "--check")
	FILTER_FLAGS=("--preset" "${PRESET}")
}

# Decide between clean and stripped when the primary pass emitted no output.
#
# --check-threats on its own is a check mode: strip-ansi writes nothing, so
# out_file is empty and diffing it against the input would call every non-empty
# unit "stripped". Two probes recover the distinction, cheapest first:
#
#   --check exits 0 when the input holds no ANSI at all — clean, and no further
#   work for the overwhelmingly common case.
#
#   Otherwise run the plain filter and diff, because "contains ANSI" is not the
#   same question as "this preset would change it": sanitize deliberately passes
#   SGR colour through, so a colourful comment really is clean under it while
#   --check still reports a sequence present.
#
# Sets UNIT_STATUS=stripped only when the preset would have altered the input.
detect_stripped() {
	local in_file="$1" desc="$2"

	local check_code=0
	strip-ansi "${CHECK_FLAGS[@]}" <"${in_file}" >/dev/null 2>&1 || check_code=$?
	case "${check_code}" in
	0) return 0 ;;
	1) ;;
	*)
		echo "::warning::strip-ansi --check exited with unexpected code ${check_code} for $(escape_annotation_message "${desc}"); leaving the status as clean since the threat scan passed."
		return 0
		;;
	esac

	local filtered
	filtered="$(mktemp "${WORK_DIR}/filtered.XXXXXX")"
	if strip-ansi "${FILTER_FLAGS[@]}" <"${in_file}" >"${filtered}" 2>/dev/null; then
		if ! diff -q "${in_file}" "${filtered}" &>/dev/null; then
			UNIT_STATUS="stripped"
		fi
	fi
	rm -f "${filtered}"
}

# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------

# Fetch all pages of comments from an API endpoint into a single JSON array file.
fetch_all_comments() {
	local endpoint="$1" out_file="$2"
	local page=1 per_page=100
	local tmp_page
	tmp_page="${WORK_DIR}/fetch-page-$$.json"

	echo "[]" >"${out_file}"

	while true; do
		if ! curl --fail --silent --show-error --location \
			--header "Authorization: Bearer ${GITHUB_TOKEN}" \
			--header "Accept: application/vnd.github+json" \
			--header "X-GitHub-Api-Version: 2022-11-28" \
			--output "${tmp_page}" \
			"${endpoint}?per_page=${per_page}&page=${page}"; then
			echo "::error::Failed to fetch page ${page} of comments from ${endpoint}. Aborting to avoid an incomplete scan." >&2
			exit 1
		fi

		# An unparseable page must not be read as "no more pages". This used to fall
		# back to `|| echo 0`, which turned a garbage or error response body into a
		# silent zero-comment scan — the same fail-open the curl check above exists
		# to prevent, reached by a different route. A genuinely empty page is a valid
		# JSON array of length 0 and still breaks the loop.
		local count
		if ! count="$("${PYTHON}" -c "import sys,json; d=json.load(open(sys.argv[1])); assert isinstance(d,list); print(len(d))" "${tmp_page}")"; then
			echo "::error::Page ${page} of ${endpoint} was not a readable JSON array. Refusing to report a clean scan." >&2
			exit 1
		fi
		if [ "${count}" -eq 0 ]; then break; fi

		# Merge this page into the combined file.
		"${PYTHON}" - "${out_file}" "${tmp_page}" <<'PYEOF'
import sys, json
with open(sys.argv[1]) as f:
    combined = json.load(f)
with open(sys.argv[2]) as f:
    page_data = json.load(f)
combined.extend(page_data)
with open(sys.argv[1], 'w') as f:
    json.dump(combined, f)
PYEOF

		if [ "${count}" -lt "${per_page}" ]; then break; fi
		page=$((page + 1))
	done

	rm -f "${tmp_page}"
}

# Update a comment body via the GitHub API (PATCH).
update_comment() {
	local update_url="$1" body_file="$2"
	local json_body
	json_body="$(
		"${PYTHON}" - "${body_file}" <<'PYEOF'
import sys, json
with open(sys.argv[1], 'r', errors='replace') as f:
    body = f.read()
print(json.dumps({"body": body}))
PYEOF
	)"
	curl --fail --silent --show-error --location \
		--request PATCH \
		--header "Authorization: Bearer ${GITHUB_TOKEN}" \
		--header "Accept: application/vnd.github+json" \
		--header "Content-Type: application/json" \
		--header "X-GitHub-Api-Version: 2022-11-28" \
		--data "${json_body}" \
		"${update_url}" >/dev/null
}

# ---------------------------------------------------------------------------
# Event context helpers
# ---------------------------------------------------------------------------

# Print the PR number if the event contains a pull request.
get_pr_number() {
	[ -f "${EVENT_PATH}" ] || return 0
	"${PYTHON}" - "${EVENT_PATH}" <<'PYEOF' 2>/dev/null || true
import sys, json
with open(sys.argv[1]) as f:
    d = json.load(f)
# pull_request events and issue_comment events on PRs both expose a PR number.
pr = d.get('pull_request') or {}
issue = d.get('issue') or {}
num = pr.get('number') or (issue.get('number') if issue.get('pull_request') else None)
if num:
    print(num)
PYEOF
}

# Print the issue number only for real issues (not PRs).
get_issue_number() {
	[ -f "${EVENT_PATH}" ] || return 0
	"${PYTHON}" - "${EVENT_PATH}" <<'PYEOF' 2>/dev/null || true
import sys, json
with open(sys.argv[1]) as f:
    d = json.load(f)
issue = d.get('issue') or {}
# Only emit a number when the event issue is a real issue, not a PR.
if issue.get('number') and not issue.get('pull_request'):
    print(issue['number'])
PYEOF
}

# ---------------------------------------------------------------------------
# Comment processing
# ---------------------------------------------------------------------------

# Run strip-ansi over one unit of text and classify the result.
#
# Args: in_file  out_file  annot_target  desc
#   annot_target — value for the `file=` annotation property on an abort
#   desc         — human description of the unit, used in the abort message
#
# Sets: UNIT_STATUS  — clean | stripped | threat
#       UNIT_STDERR  — captured strip-ansi stderr
#
# Aborts the whole run on an unexpected strip-ansi exit code, rather than
# recording a unit as clean when the scanner did not actually clear it.
classify_file() {
	local in_file="$1" out_file="$2" annot_target="$3" desc="$4"
	local exit_code=0 stderr_file
	stderr_file="$(mktemp "${WORK_DIR}/strip-ansi-stderr.XXXXXX")"
	strip-ansi "${FLAGS[@]}" <"${in_file}" >"${out_file}" 2>"${stderr_file}" || exit_code=$?
	UNIT_STDERR="$(cat "${stderr_file}" 2>/dev/null || true)"
	rm -f "${stderr_file}"

	UNIT_STATUS="clean"

	if [ "${exit_code}" -eq 77 ]; then
		# Echoback attack vector detected.
		UNIT_STATUS="threat"
	elif [ "${exit_code}" -eq 0 ]; then
		# When on-threat=strip the binary exits 0 even for content that contained
		# threats (it strips them and emits [strip-ansi:threat] lines to stderr),
		# so the stderr marker is the only signal that a threat was present.
		if [ "${ON_THREAT}" = "strip" ] && printf '%s\n' "${UNIT_STDERR}" | grep -q '^\[strip-ansi:threat\]'; then
			UNIT_STATUS="threat"
		else
			detect_stripped "${in_file}" "${desc}"
		fi
	else
		# Unexpected exit code — surface the error and abort.
		if [ -n "${UNIT_STDERR}" ]; then
			echo "::error::strip-ansi stderr: $(escape_annotation_message "${UNIT_STDERR}")"
		fi
		local ef msg
		ef="$(escape_annotation_property "${annot_target}")"
		msg="$(escape_annotation_message "strip-ansi exited with unexpected code ${exit_code} for ${desc}")"
		echo "::error file=${ef}::${msg}"
		rm -f "${in_file}" "${out_file}"
		exit "${exit_code}"
	fi
}

# Log a unit's status plus any strip-ansi stderr, one indented line per line.
log_unit() {
	local desc="$1" status="$2" stderr_out="$3"
	log "${desc}: ${status}"
	if [ -n "${stderr_out}" ]; then
		while IFS= read -r _stderr_line; do
			log "  stderr: ${_stderr_line}"
		done <<<"${stderr_out}"
	fi
}

# Process all comments in a JSON array file through strip-ansi.
#   json_file    — path to JSON array of GitHub comment objects
#   comment_type — pr_comment | review_comment | issue_comment
#   update_base  — base URL for PATCH updates (appended with /{comment_id})
process_comments_file() {
	local json_file="$1" comment_type="$2" update_base="$3"

	local count
	count="$("${PYTHON}" -c "import sys,json; print(len(json.load(open(sys.argv[1]))))" "${json_file}")"
	log "Processing ${count} ${comment_type}(s)..."

	# One Python pass writes every comment body to its own file and emits one
	# id<TAB>html_url line per comment, so each comment is visited exactly once.
	#
	# The index goes to a file and the loop reads that file, rather than the loop
	# reading a process substitution directly. Two reasons, both learned the hard
	# way: bash 3.2 (what macOS runners ship) cannot parse a heredoc inside <( ),
	# and it reports that as a "bad substitution" at runtime while still exiting 0
	# — so the scan silently found nothing. And a `done < <(...)` discards the
	# producer's exit status, which is exactly the status a gate must not ignore.
	local index_file="${WORK_DIR}/${comment_type}-index.tsv"
	if ! "${PYTHON}" - "${json_file}" "${WORK_DIR}" >"${index_file}" <<'PYEOF'
import sys, json, os
with open(sys.argv[1]) as f:
    data = json.load(f)
work_dir = sys.argv[2]
for c in data:
    cid = str(c['id'])
    body = c.get('body') or ''
    with open(os.path.join(work_dir, 'comment-body-' + cid + '.txt'), 'w', encoding='utf-8') as bf:
        bf.write(body)
    print(cid + '\t' + (c.get('html_url') or ''))
PYEOF
	then
		echo "::error::Failed to read the fetched ${comment_type} list. Refusing to report a clean scan." >&2
		exit 1
	fi

	local id html_url
	while IFS=$'\t' read -r id html_url; do
		[ -z "${id}" ] && continue

		local body_file="${WORK_DIR}/comment-body-${id}.txt"

		# Skip completely empty comment bodies.
		if [ ! -s "${body_file}" ]; then
			log "${comment_type} ${id}: clean (empty body)"
			rm -f "${body_file}"

			local entry
			entry="$(build_comment_entry "${id}" "${comment_type}" "${html_url}" "clean" '""')"
			# output is already '""' (empty), so full_entry == cap_entry here.
			_append_entry "${entry}" "${entry}"
			continue
		fi

		local out_file="${WORK_DIR}/comment-out-${id}.stripped"

		classify_file "${body_file}" "${out_file}" "${html_url}" "${comment_type} ${id}"
		local status="${UNIT_STATUS}" stderr_out="${UNIT_STDERR}"

		# A detected threat yields no output content unless on-threat=strip, in
		# which case the stripped body is what got written back.
		local out_json='""'
		if [ "${status}" != "threat" ] || [ "${ON_THREAT}" = "strip" ]; then
			out_json="$(json_file_content "${out_file}")"
		fi

		if [ "${status}" = "threat" ]; then
			THREAT_DETECTED=true
			COMMENTS_WITH_THREATS+="${html_url}"$'\n'

			if [ "${ON_THREAT}" = "warn" ]; then
				msg="$(escape_annotation_message "Echoback attack vector detected in ${comment_type} (${html_url})")"
				echo "::warning::${msg}"
			fi
		fi

		# Write back only when there is genuinely different content to write.
		# `--check-threats --on-threat=strip` removes threats; it does NOT apply the
		# preset's ordinary filtering, so out_file differs from the body exactly
		# when a threat was stripped. Gating on the bytes rather than on `status`
		# keeps this from claiming to have cleaned a comment it left untouched: a
		# status of `stripped` means "the preset would alter this", which is not
		# something strip mode acts on.
		if [ "${ON_THREAT}" = "strip" ] && ! diff -q "${body_file}" "${out_file}" &>/dev/null; then
			if update_comment "${update_base}/${id}" "${out_file}"; then
				log "Updated ${comment_type} ${id} to remove threats."
			else
				echo "::warning::Failed to update ${comment_type} ${id} via API." >&2
			fi
		fi

		log_unit "${comment_type} ${id}" "${status}" "${stderr_out}"

		rm -f "${body_file}" "${out_file}"

		local entry cap_entry
		entry="$(build_comment_entry "${id}" "${comment_type}" "${html_url}" "${status}" "${out_json}")"
		cap_entry="$(build_comment_entry "${id}" "${comment_type}" "${html_url}" "${status}" '""')"
		_append_entry "${entry}" "${cap_entry}"

	done <"${index_file}"
}

# ---------------------------------------------------------------------------
# Event-payload processing
# ---------------------------------------------------------------------------

# Scan the untrusted text fields of the webhook payload.
#
# This reads GITHUB_EVENT_PATH rather than re-fetching the thread from the API,
# and that choice is the whole point of this surface. A consumer that reads the
# payload — anthropics/claude-code-action does, deliberately, as its own TOCTOU
# defence — sees the bytes as they were when the workflow was triggered. Those
# bytes cannot be edited afterwards. Re-fetching would let an attacker trigger
# on hostile text, edit it clean, and pass a scan whose subject is not the text
# the consumer will actually read.
#
# It follows that this surface is READ-ONLY: on-threat=strip cannot rewrite the
# payload, so a threat here is reported, never repaired. See the on-threat=strip
# warning below.
process_payload_fields() {
	if [ ! -f "${EVENT_PATH}" ]; then
		echo "::warning::scan-event-payload=true but no event payload is available at GITHUB_EVENT_PATH. Skipping payload scan."
		return 0
	fi

	local field url count=0

	# Written to a file and read back rather than piped through <( ) — see the
	# note in process_comments_file for why that shape is unusable here.
	local index_file="${WORK_DIR}/payload-fields.tsv"
	if ! "${PYTHON}" - "${EVENT_PATH}" "${WORK_DIR}" >"${index_file}" <<'PYEOF'
import sys, json, os

event_path, work_dir = sys.argv[1], sys.argv[2]
with open(event_path, encoding='utf-8') as f:
    event = json.load(f)

# Every untrusted free-text field a consumer of this payload can read. Each is
# reported under its literal payload path, never reinterpreted: on an
# issue_comment event fired from a pull request, GitHub exposes the pull request
# through `issue`, so `issue.body` there IS the pull request's body. Relabelling
# it would misdescribe where the bytes came from.
CONTAINERS = ('issue', 'pull_request', 'comment', 'review')
TEXT_FIELDS = ('title', 'body')

for container in CONTAINERS:
    obj = event.get(container) or {}
    if not isinstance(obj, dict):
        continue
    url = obj.get('html_url') or ''
    for name in TEXT_FIELDS:
        value = obj.get(name)
        # Absent (comments and reviews have no title) or empty — nothing to scan.
        if not value or not isinstance(value, str):
            continue
        field = container + '.' + name
        path = os.path.join(work_dir, 'payload-' + field.replace('.', '_') + '.txt')
        with open(path, 'w', encoding='utf-8') as out:
            out.write(value)
        print(field + '\t' + url)
PYEOF
	then
		echo "::error::Failed to read the event payload at ${EVENT_PATH}. Refusing to report a clean scan." >&2
		exit 1
	fi

	while IFS=$'\t' read -r field url; do
		[ -z "${field}" ] && continue
		count=$((count + 1))

		# The extractor writes one file per field, named after the field path
		# with dots flattened to underscores.
		local in_file="${WORK_DIR}/payload-${field//./_}.txt"
		local out_file="${WORK_DIR}/payload-${field//./_}.stripped"

		classify_file "${in_file}" "${out_file}" "${url}" "payload field ${field}"
		local status="${UNIT_STATUS}" stderr_out="${UNIT_STDERR}"

		local out_json='""'
		if [ "${status}" != "threat" ]; then
			out_json="$(json_file_content "${out_file}")"
		fi

		if [ "${status}" = "threat" ]; then
			PAYLOAD_THREAT_DETECTED=true
			PAYLOAD_WITH_THREATS+="${field}"$'\n'

			local msg
			case "${ON_THREAT}" in
			warn)
				msg="$(escape_annotation_message "Echoback attack vector detected in payload field ${field} (${url})")"
				echo "::warning::${msg}"
				;;
			strip)
				# Honesty over symmetry: the payload is immutable, so there is
				# nothing to strip. Saying so is the only safe behaviour — a
				# caller who set strip expecting protection is not getting any,
				# and the threat still reaches whatever reads the payload.
				msg="$(escape_annotation_message "Echoback attack vector detected in payload field ${field} (${url}). The webhook payload is immutable, so it cannot be stripped; the threat is reported only. Use on-threat=fail to block on it.")"
				echo "::warning::${msg}"
				;;
			esac
		fi

		log_unit "payload field ${field}" "${status}" "${stderr_out}"

		rm -f "${in_file}" "${out_file}"

		local entry cap_entry
		entry="$(build_comment_entry "${field}" "payload_field" "${url}" "${status}" "${out_json}")"
		cap_entry="$(build_comment_entry "${field}" "payload_field" "${url}" "${status}" '""')"
		_append_entry "${entry}" "${cap_entry}"

	done <"${index_file}"

	if [ "${count}" -eq 0 ]; then
		log "No untrusted text fields present in the event payload."
	fi
}

# Build a JSON result entry for a single comment.
# Args: id, comment_type, html_url, status, out_json
build_comment_entry() {
	local id="$1" comment_type="$2" html_url="$3" status="$4" out_json="$5"
	echo "{\"id\":$(json_string "${id}"),\"type\":\"${comment_type}\",\"url\":$(json_string "${html_url}"),\"status\":\"${status}\",\"output\":${out_json}}"
}

# Open and close an accumulation phase. Comments and payload fields each build
# their own results array, but share one accumulator triple — bash 3.x has no
# namerefs, so the phase copies the finished string out rather than the appender
# writing through to a caller-named variable.
_results_begin() {
	RESULTS_JSON="["
	FIRST_ENTRY=true
	RESULTS_CAPPED=false
}

_results_end() {
	RESULTS_JSON+="]"
}

# Append a JSON entry to RESULTS_JSON, honouring the global size cap.
# Args: full_entry  cap_entry (same entry but with output set to "")
# Once the cap is reached, metadata-only (cap) entries are still appended until
# even a content-free entry would exceed the limit, matching run.sh behaviour.
_append_entry() {
	local entry="$1" cap_entry="$2"

	local sep_bytes=1
	[ "${FIRST_ENTRY}" = "true" ] && sep_bytes=0

	# If not yet capped, try the full entry first.
	if [ "${RESULTS_CAPPED}" = "false" ]; then
		local projected
		projected=$(($(byte_len "${RESULTS_JSON}") + $(byte_len "${entry}") + sep_bytes))
		if [ "${projected}" -le "${MAX_RESULTS_BYTES}" ]; then
			if [ "${FIRST_ENTRY}" = "true" ]; then FIRST_ENTRY=false; else RESULTS_JSON+=","; fi
			RESULTS_JSON+="${entry}"
			return
		fi
		# Full entry doesn't fit; switch to content-free entries for the remainder.
		RESULTS_CAPPED=true
		log "Global comment-results JSON cap (${MAX_RESULTS_BYTES} bytes) reached; omitting output content for remaining comments."
		entry="${cap_entry}"
	else
		entry="${cap_entry}"
	fi

	# Try the content-free (cap) entry.
	local projected
	projected=$(($(byte_len "${RESULTS_JSON}") + $(byte_len "${entry}") + sep_bytes))
	if [ "${projected}" -gt "${MAX_RESULTS_BYTES}" ]; then
		log "Global comment-results JSON cap (${MAX_RESULTS_BYTES} bytes) prevents adding further entries; truncating results list."
		return
	fi

	if [ "${FIRST_ENTRY}" = "true" ]; then FIRST_ENTRY=false; else RESULTS_JSON+=","; fi
	RESULTS_JSON+="${entry}"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

build_flags

THREAT_DETECTED=false
COMMENTS_WITH_THREATS=""
PAYLOAD_THREAT_DETECTED=false
PAYLOAD_WITH_THREATS=""
COMMENT_RESULTS_JSON="[]"
PAYLOAD_RESULTS_JSON="[]"

_results_begin

# --- PR comments ---
if [ "${CLEAN_PR_COMMENTS}" = "true" ]; then
	PR_NUMBER="$(get_pr_number)"
	if [ -z "${PR_NUMBER}" ]; then
		echo "::warning::clean-pr-comments=true but no pull request found in the event context. Skipping PR comment scan."
	else
		log "Scanning PR #${PR_NUMBER} comments in ${REPO}..."

		# PR discussion comments (issues endpoint)
		pr_comments_file="${WORK_DIR}/pr-comments.json"
		fetch_all_comments "${API_URL}/repos/${REPO}/issues/${PR_NUMBER}/comments" "${pr_comments_file}"
		process_comments_file "${pr_comments_file}" "pr_comment" "${API_URL}/repos/${REPO}/issues/comments"
		rm -f "${pr_comments_file}"

		# PR review comments (pulls endpoint)
		review_comments_file="${WORK_DIR}/pr-review-comments.json"
		fetch_all_comments "${API_URL}/repos/${REPO}/pulls/${PR_NUMBER}/comments" "${review_comments_file}"
		process_comments_file "${review_comments_file}" "review_comment" "${API_URL}/repos/${REPO}/pulls/comments"
		rm -f "${review_comments_file}"
	fi
fi

# --- Issue comments ---
if [ "${CLEAN_ISSUE_COMMENTS}" = "true" ]; then
	ISSUE_NUMBER="$(get_issue_number)"
	if [ -z "${ISSUE_NUMBER}" ]; then
		echo "::warning::clean-issue-comments=true but no issue found in the event context. Skipping issue comment scan."
	else
		log "Scanning issue #${ISSUE_NUMBER} comments in ${REPO}..."

		issue_comments_file="${WORK_DIR}/issue-comments.json"
		fetch_all_comments "${API_URL}/repos/${REPO}/issues/${ISSUE_NUMBER}/comments" "${issue_comments_file}"
		process_comments_file "${issue_comments_file}" "issue_comment" "${API_URL}/repos/${REPO}/issues/comments"
		rm -f "${issue_comments_file}"
	fi
fi

_results_end
COMMENT_RESULTS_JSON="${RESULTS_JSON}"

# --- Event payload ---
if [ "${SCAN_EVENT_PAYLOAD}" = "true" ]; then
	log "Scanning event payload text fields..."
	_results_begin
	process_payload_fields
	_results_end
	PAYLOAD_RESULTS_JSON="${RESULTS_JSON}"
fi

# ---------------------------------------------------------------------------
# Emit outputs to GITHUB_OUTPUT
# ---------------------------------------------------------------------------

# Pick a heredoc delimiter that cannot appear in either list. Both are checked
# against the same delimiter so the two multi-line outputs stay independent.
CWT_DELIM="_STRIP_ANSI_COMMENTS_EOF_${$}_${GITHUB_RUN_ID:-0}_${RANDOM}${RANDOM}"
while printf '%s\n%s\n' "${COMMENTS_WITH_THREATS}" "${PAYLOAD_WITH_THREATS}" | grep -Fqx "${CWT_DELIM}"; do
	CWT_DELIM="_STRIP_ANSI_COMMENTS_EOF_${$}_${GITHUB_RUN_ID:-0}_${RANDOM}${RANDOM}"
done

{
	echo "comment-results=${COMMENT_RESULTS_JSON}"
	echo "comment-threat-detected=${THREAT_DETECTED}"
	printf 'comments-with-threats<<%s\n%s%s\n' "${CWT_DELIM}" "${COMMENTS_WITH_THREATS}" "${CWT_DELIM}"
	echo "payload-results=${PAYLOAD_RESULTS_JSON}"
	echo "payload-threat-detected=${PAYLOAD_THREAT_DETECTED}"
	printf 'payload-with-threats<<%s\n%s%s\n' "${CWT_DELIM}" "${PAYLOAD_WITH_THREATS}" "${CWT_DELIM}"
} >>"${GITHUB_OUTPUT}"

log "Done. comment-threat-detected=${THREAT_DETECTED} payload-threat-detected=${PAYLOAD_THREAT_DETECTED}"
