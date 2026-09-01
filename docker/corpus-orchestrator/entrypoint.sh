#!/bin/sh
set -eu

ARGS="
  --csv /config/all_repos.csv
  --output /out/corpus
  --work-dir /work/repos
  --tools snyk
  --repo-workers ${REPO_WORKERS:-1}
  --extract-workers ${EXTRACT_WORKERS:-8}
  --progress-file /out/corpus/progress.jsonl
  --limit ${CORPUS_LIMIT:-0}
  --offset ${CORPUS_OFFSET:-0}
"

if [ "${CORPUS_FORCE:-0}" = "1" ]; then
  ARGS="$ARGS --force"
fi

# shellcheck disable=SC2086
exec python scripts/orchestrator.py $ARGS "$@"
