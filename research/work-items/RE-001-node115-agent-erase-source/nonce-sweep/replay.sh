set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
bash "$q/../nonce-admission/replay.sh" >work/prune-history
grep -E '^rustc |^GNU|^Python|test result|^\{' work/prune-history
sha256sum "$b" "$s"/{Cargo.lock,nonce.rs,tests/prune.rs}
readelf -wf "$b"|grep -E 'pc=0*(2bdf8f0|3be7fc0|3ed33f0|3d97890)\.'
readelf -rW "$b"|grep -E '^0+64e7908 '
dump(){ objdump -Mintel -d --start-address="0x$1" --stop-address="0x$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 2be4088 2be414f
dump 3be7fc0 3be7fe2
dump 3be8463 3be847a
dump 3ed33f0 3ed3412
dump 3d97890 3d97a86
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/sweep-probe
python3 -B "$q/check.py"
