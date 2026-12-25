#!/usr/bin/env bash
# From the repository root, use a prepared locked restore build from twin35.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$(cd "${1:?supply twin35 directory containing target/release}" && pwd)
export PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
s=$(mktemp -d)
trap 'rm -r -- "$s"' EXIT
python3 -B "$p/shlex-source.py" "$d" > "$s/shlex.json"
python3 -B - "$p/shlex.json" "$s/shlex.json" <<'PY'
import json,sys
a,b=[json.load(open(file)) for file in sys.argv[1:]]
for key in ('features','source','package','rustflags'):
    if a[key]!=b[key]:
        raise ValueError("shlex input "+key)
print("PASS shlex features, flags and complete library sources")
PY
for mode in file shared profile msg2 msg4 retained; do
    out="$s/$mode"
    case "$mode" in
        profile|shared|file)
            bash "$p/build.sh" "$d" "$out" "$mode" "$PWD"
            python3 -B "$p/objects.py" "$out" "$mode" --check
            if [[ $mode == profile ]]; then cp "$out/libanyhow.rlib" "$s/"; fi
            ;;
        msg2|msg4)
            bash "$p/message.sh" "$d" "$out" "${mode#msg}" "$s"
            ;;
        retained)
            bash "$p/message.sh" "$d" "$out" 4 "$s" retain
            ;;
    esac
    if [[ $mode != file ]]; then
        python3 -B "$p/references.py" "$mode" "$out"
    fi
    rm -r -- "$out"
done
