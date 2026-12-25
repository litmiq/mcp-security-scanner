#!/usr/bin/env bash
# Scan the pull request's base commit so the comment can show what changed. Never fails the build.
set -u
[ -n "${LITMIQ_BASE_SHA:-}" ] || exit 0
[ -z "${LITMIQ_REPO:-}" ] || exit 0
case "$LITMIQ_PATH" in /*|*..*) echo "Litmiq base comparison skipped: path is outside the repository."; exit 0;; esac
out="$RUNNER_TEMP/litmiq-base"
rm -rf "$out"; mkdir -p "$out/tree"
if ! git cat-file -e "$LITMIQ_BASE_SHA^{commit}" 2>/dev/null; then
  git fetch --no-tags --depth=1 origin "$LITMIQ_BASE_SHA" >/dev/null 2>&1 || { echo "::notice::Litmiq could not fetch the base commit, so the comment has no comparison."; exit 0; }
fi
git archive "$LITMIQ_BASE_SHA" | tar -x -C "$out/tree" || exit 0
[ -d "$out/tree/$LITMIQ_PATH" ] || { echo "Litmiq base comparison skipped: path does not exist on the base branch."; exit 0; }
env -u GITHUB_OUTPUT -u GITHUB_STEP_SUMMARY python3 "$GITHUB_ACTION_PATH/litmiq_scan.py" "$out/tree/$LITMIQ_PATH" --no-fail --json-out "$out/report.json" >/dev/null || exit 0
rm -rf "$out/tree"
echo "report=$out/report.json" >> "$GITHUB_OUTPUT"
