set -euo pipefail
p=$(dirname "$0")
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
timeout 120 bash "$p/../timer-budget/run.sh" >"$tmp" 2>&1 || { tail -35 "$tmp"; exit 1; }
sed -e "s|$PWD|<repo>|g" -e 's/ *$//' "$tmp" >"$p/tests.log"
sed "s@^p=.*@p=$p@" "$p/../writable-recheck/replay.sh" | bash >"$p/replay.log"
sed "s@^here=.*@here=Path('$p').resolve()@" "$p/../writable-recheck/writable.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
python3 -B "$p/check_notify.py" >"$p/static.log"
