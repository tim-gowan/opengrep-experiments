#!/bin/sh
set -eu

: "${SNYK_TOKEN:?SNYK_TOKEN is required}"
: "${SCAN_TARGET:?SCAN_TARGET is required}"
: "${OUT_SARIF:?OUT_SARIF is required}"

mkdir -p "$(dirname "$OUT_SARIF")"

# Snyk exits non-zero when issues are found; SARIF may still be written.
set +e
snyk code test \
  --sarif-file-output="${OUT_SARIF}" \
  "${SCAN_TARGET}"
exit_code=$?
set -e

if [ ! -s "${OUT_SARIF}" ]; then
  echo "error: SARIF not produced (exit ${exit_code})" >&2
  exit "${exit_code:-1}"
fi

echo "SARIF written to ${OUT_SARIF} (snyk exit ${exit_code})" >&2
exit 0
