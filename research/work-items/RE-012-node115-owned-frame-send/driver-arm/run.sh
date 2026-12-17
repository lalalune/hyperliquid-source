set -euo pipefail
p=$(dirname "$0")
# Keep earlier packet outputs immutable while replaying against this build.
sed -e "s@^p=.*@p=$p@" -e '/^python3 -B/d' "$p/../driver-notify/run.sh" | bash
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../driver-notify/check_notify.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../epoll-dispatch/flags.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed "s@^here = .*@here = Path('$p').resolve()@" "$p/../wait-turn/check_wait.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../signal-drain/drain.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../park-deadline/check_deadline.py" | python3 -B - | grep -E '^(matches|mutated)' >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../wheel-park/check_wheel.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../timer-poll/compare.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../timer-wake/compare.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
cargo +1.95.0 clippy --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --all-targets -- -D warnings
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../registrar/compare.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../entry-poll/compare.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
sed -E "s@^here *=.*@here = Path('$p').resolve()@" "$p/../wheel-insert/compare.py" | python3 -B - | grep -E "^(matches|mutated)" >>"$p/replay.log"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for build in a b; do
  cargo +1.95.0 rustc --manifest-path src/node115-owned-frame-send/Cargo.toml --offline --locked --release --lib --target-dir "$tmp/$build" -- -C overflow-checks=yes --emit=obj
done
python3 -B "$p/compare.py" "$tmp/a" "$tmp/b" >"$p/static.log"
