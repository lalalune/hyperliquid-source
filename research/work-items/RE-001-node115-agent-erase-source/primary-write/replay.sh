set -euo pipefail
p=$(dirname "$0")
a=research/work-items/RE-010-node115-agent-approval
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
python3 -V
objdump --version | head -1
sha256sum "$a"/{verify.py,writes.jsonl,cases.jsonl} "$s/tests/approval.rs"
python3 "$a/verify.py"
readelf -wf "$b" | grep -E 'pc=0*(2c75620|3be8990|3be79a0|4715c00|3ed5120)\.'
readelf -rW "$b" | grep -E '^0+64e7ed[08] '
dump(){ objdump -Mintel -d --start-address="$1" --stop-address="$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 0x2c75ac2 0x2c75bb8
dump 0x2c75c15 0x2c75c5c
dump 0x2c75d3b 0x2c75d8e
dump 0x2c75e0c 0x2c75e57
dump 0x3be8990 0x3be8dc1 | grep -E 'call|0x54|0x1a2|0x90\]|0x120\]|je |jne '
dump 0x4715c00 0x4715cf9 | grep call
dump 0x3ed5217 0x3ed5286
bash "$p/../decoded-tracker/replay.sh"
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$p/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/shared-primary
python3 "$p/check.py"
