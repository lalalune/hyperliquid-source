set -euo pipefail
p=$(dirname "$0")
# Keep earlier packet outputs immutable while replaying against this build.
sed -e "s@^p=.*@p=$p@" -e '/^python3 -B/d' "$p/../driver-notify/run.sh" | bash
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../driver-notify/check_notify.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../epoll-dispatch/flags.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../wait-turn/check_wait.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../signal-drain/drain.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
python3 -B "$p/check_deadline.py" >"$p/static.log"
