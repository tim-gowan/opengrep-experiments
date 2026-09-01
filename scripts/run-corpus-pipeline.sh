#!/usr/bin/env bash
# SARIF corpus pipeline entrypoint (POSIX).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CSV="${CORPUS_CSV:-G:/GitHub/structural-hashing/research/repo_survey/repos/all_repos.csv}"
OUTPUT="${CORPUS_OUTPUT:-$ROOT/outputs/corpus}"
WORK="${CORPUS_WORK:-$ROOT/work/corpus-repos}"
REPO_WORKERS="${REPO_WORKERS:-1}"
EXTRACT_WORKERS="${EXTRACT_WORKERS:-4}"
USE_DOCKER="${USE_DOCKER:-0}"
LIMIT="${LIMIT:-0}"
OFFSET="${OFFSET:-0}"

mkdir -p "$OUTPUT" "$WORK"

if [[ -z "${SNYK_TOKEN:-}" ]]; then
  echo "error: SNYK_TOKEN is required" >&2
  exit 1
fi

ARGS=(
  --csv "$CSV"
  --output "$OUTPUT"
  --work-dir "$WORK"
  --tools snyk
  --repo-workers "$REPO_WORKERS"
  --extract-workers "$EXTRACT_WORKERS"
  --progress-file "$OUTPUT/progress.jsonl"
)

if [[ "$LIMIT" -gt 0 ]]; then
  ARGS+=(--limit "$LIMIT")
fi
if [[ "$OFFSET" -gt 0 ]]; then
  ARGS+=(--offset "$OFFSET")
fi
if [[ "$USE_DOCKER" == "1" ]]; then
  ARGS+=(--docker)
fi

echo "Starting corpus pipeline (output=$OUTPUT)"
python "$ROOT/scripts/orchestrator.py" "${ARGS[@]}"
