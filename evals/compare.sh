#!/usr/bin/env bash
# Compares this version with SigmaGen 0.1.2, the last one to use temperature.
#
#   evals/compare.sh setup   free: installs both versions and builds their knowledge bases
#   evals/compare.sh run     COSTS MONEY (at most about $6): 3 x 36 requests to Claude
#
# "run" asks for an Anthropic API key. It is not shown, saved or logged.
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD
cache=$here/.cache
python=${PYTHON:-python3.12}

setup() {
  mkdir -p "$cache/kb-old" "$cache/kb-new"
  [ -d "$cache/old" ] || "$python" -m venv "$cache/old"
  [ -d "$cache/new" ] || "$python" -m venv "$cache/new"
  "$cache/old/bin/pip" install -q "sigmagen==0.1.2" &
  "$cache/new/bin/pip" install -q --force-reinstall --no-deps "$here/.." &&
    "$cache/new/bin/pip" install -q "$here/..[evals]"
  wait $!
  (cd "$cache/kb-old" && ../old/bin/sigmagen ingest all)
  (cd "$cache/kb-new" && ../new/bin/sigmagen ingest all)
}

run() {
  if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    read -rsp "Anthropic API key (hidden): " ANTHROPIC_API_KEY && echo
    export ANTHROPIC_API_KEY
  fi
  export ANTHROPIC_MODEL=claude-sonnet-4-6 # the default model, and one that still takes temperature
  # One request first, so a wrong key or a rejected format stops here.
  (cd "$cache/kb-new" && ../new/bin/sigmagen generate -t T1059.001 -o "$cache/smoke")
  (cd "$cache/kb-old" && ../old/bin/python "$here/generate.py" 0.1.2-temperature-0.2 --max-usd 2 --yes)
  (cd "$cache/kb-old" && ../old/bin/python "$here/generate.py" 0.1.2-no-temperature --no-temperature --max-usd 2 --yes)
  (cd "$cache/kb-new" && ../new/bin/python "$here/generate.py" 0.2.0 --max-usd 2 --yes)
  "$cache/new/bin/python" score.py results/*.json
}

case "${1:-}" in
  setup) setup ;;
  run) run ;;
  *) sed -n '2,8p' "$0" ;;
esac
