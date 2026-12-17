set -euo pipefail
q=$(dirname "$0")
mkdir -p work
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
bash "$q/../primary-write/replay.sh" >work/approval-history.log
grep -E 'SHA|hl-node|src/node115-agent-erase-state/|test result|cases|compared|rustc |exact FDEs|writer cases|^GNU|^Python' work/approval-history.log
sha256sum "$s/tests/named.rs"
readelf -wf "$b" | grep -E 'pc=0*(2c75620|3be7200)\.'
readelf -rW "$b" | grep -E '^0+64e(7ee0|0f78) '
objdump -s --start-address=0x7c936d --stop-address=0x7c93a9 "$b" | sed 's/ *$//'
dump(){ objdump -Mintel -d --start-address="$1" --stop-address="$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 0x2c75620 0x2c7637b | grep -E '2c75(8ae|8b8|9[89a][0-9a-f]|9de|9e8|a[9ab][0-9a-f]|bd5|e79|f54|fd6|fe.|ff.)|2c760[0-8].:'
dump 0x3be7200 0x3be7996 | grep -E 'call|3be7(21.|22.|23b|25.|26.|3f.|4[0-6].|5e.|5f.|6[0-a].|7a6|8c.)|0x120\]'
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/l1-approval
python3 "$q/check.py"
