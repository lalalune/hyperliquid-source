#!/bin/bash
# Run every test binary of a `cargo test --no-run --message-format json` build, several at a time.
# usage: run_tests.sh BUILD.json OUT JOBS     (from the repository root)
# Each binary has its own network namespace with only a loopback device, so fixed test ports cannot clash
# and nothing can leave the machine. Doc tests run separately with `cargo test --doc`.
set -eu
json=$(realpath "$1") out=$(realpath -m "$2") jobs=$3; mkdir "$out"
export out CARGO_MANIFEST_DIR=$PWD/src/hl-node
python3 -c '
import json, sys
for line in open(sys.argv[1]):
    d = json.loads(line) if line.startswith("{") else {}
    if d.get("profile", {}).get("test") and d.get("executable"): print(d["executable"])' "$json" | sort > "$out/binaries"
cd src/hl-node
xargs -P "$jobs" -I{} bash -c '
    name=$(basename "$1"); s=$(date +%s.%N); code=0
    timeout 900 unshare -Un --map-current-user --keep-caps sh -c "ip link set lo up && exec setpriv --ambient-caps=-all --inh-caps=-all \"\$0\"" "$1" > "$out/$name.log" 2>&1 || code=$?
    echo "$name rc=$code seconds=$(echo "$(date +%s.%N) - $s" | bc) $(grep "^test result" "$out/$name.log")"' _ {} < "$out/binaries" > "$out/summary"
python3 - "$out" <<'P'
import re, sys
from pathlib import Path
out = Path(sys.argv[1]); rows = (out / 'summary').read_text().split('\n')[:-1]
n = lambda word: sum(int(m) for r in rows for m in re.findall(rf'(\d+) {word}', r))
bad = [r for r in rows if ' rc=0 ' not in r or 'test result: ok' not in r]
print(f"binaries={len(rows)}/{len((out / 'binaries').read_text().split())} passed={n('passed')} failed={n('failed')} ignored={n('ignored')} bad={len(bad)}")
print('\n'.join(bad))
P
