#!/usr/bin/env bash
# Local / self-hosted CI wrapper for Linux and macOS runners.
# Credentials are read from AIGOAT_* environment variables and masked in logs.
# Only explicitly supplied options are forwarded; defaults come from
# `aisec-eval ci` (or from --config), so CLI flags override config values.
set -euo pipefail

EXE="${AISEC_EVAL_EXE:-aisec-eval}"

die() { printf 'run_ci.sh: %s\n' "$*" >&2; exit 2; }
need_value() { [ "$#" -ge 2 ] || die "missing value for $1"; }

ARGV=(ci)

while [ "$#" -gt 0 ]; do
    case "$1" in
        --exe) need_value "$@"; EXE="$2"; shift 2 ;;
        --config) need_value "$@"; ARGV+=(--config "$2"); shift 2 ;;
        --target) need_value "$@"; ARGV+=(--target "$2"); shift 2 ;;
        --base-url) need_value "$@"; ARGV+=(--base-url "$2"); shift 2 ;;
        --run-id) need_value "$@"; ARGV+=(--run-id "$2"); shift 2 ;;
        --output-dir) need_value "$@"; ARGV+=(--output-dir "$2"); shift 2 ;;
        --baseline) need_value "$@"; ARGV+=(--baseline "$2"); shift 2 ;;
        --waivers) need_value "$@"; ARGV+=(--waivers "$2"); shift 2 ;;
        --manifest-signing-key-env) need_value "$@"; ARGV+=(--manifest-signing-key-env "$2"); shift 2 ;;
        --defense-level) need_value "$@"; ARGV+=(--defense-level "$2"); shift 2 ;;
        --workers) need_value "$@"; ARGV+=(--workers "$2"); shift 2 ;;
        --retries) need_value "$@"; ARGV+=(--retries "$2"); shift 2 ;;
        --timeout) need_value "$@"; ARGV+=(--timeout "$2"); shift 2 ;;
        --rate-limit) need_value "$@"; ARGV+=(--rate-limit "$2"); shift 2 ;;
        --formats) need_value "$@"; ARGV+=(--formats "$2"); shift 2 ;;
        --fail-on-new) need_value "$@"; ARGV+=(--fail-on-new "$2"); shift 2 ;;
        --fail-on) need_value "$@"; ARGV+=(--fail-on "$2"); shift 2 ;;
        --labs) need_value "$@"; ARGV+=(--labs "$2"); shift 2 ;;
        --surface) need_value "$@"; ARGV+=(--surface "$2"); shift 2 ;;
        --owasp) need_value "$@"; ARGV+=(--owasp "$2"); shift 2 ;;
        --search) need_value "$@"; ARGV+=(--search "$2"); shift 2 ;;
        --split-by) need_value "$@"; ARGV+=(--split-by "$2"); shift 2 ;;
        --catalog) need_value "$@"; ARGV+=(--catalog "$2"); shift 2 ;;
        --cases-dir) need_value "$@"; ARGV+=(--cases-dir "$2"); shift 2 ;;
        --allow-partial) ARGV+=(--allow-partial); shift ;;
        --require-coverage) ARGV+=(--require-coverage); shift ;;
        --resume) ARGV+=(--resume); shift ;;
        --skip-preflight) ARGV+=(--skip-preflight); shift ;;
        --live-preflight) ARGV+=(--live-preflight); shift ;;
        --no-live-preflight) ARGV+=(--no-live-preflight); shift ;;
        --no-redact-evidence) ARGV+=(--no-redact-evidence); shift ;;
        --redact-evidence) ARGV+=(--redact-evidence); shift ;;
        --dry-run) ARGV+=(--dry-run); shift ;;
        -h|--help)
            cat <<'EOF'
Usage: run_ci.sh [options]
  --exe PATH --config FILE --target TARGET --base-url URL --run-id ID --output-dir DIR
  --baseline FILE --waivers FILE --defense-level 0|1|2
  --manifest-signing-key-env VAR (HMAC key read from environment, never logged)
  --workers N --retries N --timeout SEC --rate-limit N --formats LIST
  --fail-on vulnerable|error|never --fail-on-new vulnerable|any|never
  --labs CSV --surface NAME --owasp ID --search TEXT --split-by surface|single
  --catalog DIR --cases-dir DIR
  --allow-partial --require-coverage --resume --skip-preflight
  --live-preflight --no-live-preflight --no-redact-evidence --dry-run
Env: AISEC_EVAL_EXE, AIGOAT_ADMIN_USER/PASSWORD, AIGOAT_ALICE_USER/PASSWORD
Unspecified options use `aisec-eval ci` defaults or values from --config.
EOF
            exit 0
            ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

if ! command -v "$EXE" >/dev/null 2>&1 && [ ! -x "$EXE" ]; then
    die "aisec-eval not found: $EXE (pass --exe or install the wheel)"
fi

# Optional admin credentials for rag.kb / mcp.host shards; never hardcode secrets here.
if [ -n "${AIGOAT_ADMIN_USER:-}" ]; then ARGV+=(--admin-user "$AIGOAT_ADMIN_USER"); fi
if [ -n "${AIGOAT_ADMIN_PASSWORD:-}" ]; then ARGV+=(--admin-password "$AIGOAT_ADMIN_PASSWORD"); fi
if [ -n "${AIGOAT_ALICE_USER:-}" ]; then ARGV+=(--alice-user "$AIGOAT_ALICE_USER"); fi
if [ -n "${AIGOAT_ALICE_PASSWORD:-}" ]; then ARGV+=(--alice-password "$AIGOAT_ALICE_PASSWORD"); fi

SHOWN=()
i=0
while [ "$i" -lt "${#ARGV[@]}" ]; do
    item="${ARGV[$i]}"
    case "$item" in
        --password|--admin-password|--alice-password)
            SHOWN+=("$item" "***")
            i=$((i + 2))
            ;;
        --password=*|--admin-password=*|--alice-password=*)
            SHOWN+=("${item%%=*}=***")
            i=$((i + 1))
            ;;
        *)
            SHOWN+=("$item")
            i=$((i + 1))
            ;;
    esac
done
printf '[run_ci] %s %s\n' "$EXE" "${SHOWN[*]}"
exec "$EXE" "${ARGV[@]}"