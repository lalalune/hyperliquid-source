set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
bash "$q/../approval-write/replay.sh" >work/raw-history.log
grep -E 'exact FDEs|call inputs|^rustc |^GNU|^Python|test result|compared|writer_states' work/raw-history.log
sha256sum "$b" "$s"/{lib,tracker,approval}.rs research/work-items/RE-010-node115-agent-approval/{cases,writes}.jsonl
readelf -wf "$b" | grep -E 'pc=0*(2cf0c40|44b7020|3d4f490|2c75620)\.'
readelf -rW "$b" | grep -E '^0+64e(7fa0|96c0) '
objdump -s --start-address=0x7d2b95 --stop-address=0x7d2bad "$b" | sed 's/ *$//'
dump(){ objdump -Mintel -d --start-address="$1" --stop-address="$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 0x2c05f77 0x2c05f7c
dump 0x2cf0c40 0x2cf1096 | grep -E 'call|2cf0d[34].:'
dump 0x44b7020 0x44b76d8 | grep -E 'call|0x57|0x89|44b(7053|7095|7229|72ba|748f):'
dump 0x2c75620 0x2c7637b | grep -E ',0x(55|58|173)$|2c75822:'
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/raw-agent
python3 "$q/check.py"
