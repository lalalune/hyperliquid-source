set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
bash "$q/../account-allowance/replay.sh" >work/cleanup-history
grep -E '^rustc |^GNU|^Python|test result|^\{' work/cleanup-history
python3 -c 'import capstone;print(capstone.__version__)'
sha256sum "$b" "$s"/{Cargo.lock,lib.rs,tracker.rs,cleanup.rs,tests/cleanup.rs}
readelf -wf "$b" | grep -E 'pc=0*(3be8660|3ed2e10|3d96e50|39139b0|3d3a760|3ed4360|3ed26e0|4715f30|3ed5ab0)\.'
readelf -rW "$b" | grep -E '^0+64(e7900|dfb50) '
dump(){ objdump -Mintel -d --start-address="0x$1" --stop-address="0x$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 2be3e9c 2be3ed3
dump 3be8660 3be8938
dump 3ed2e10 3ed2e36
dump 3d96e50 3d97260|grep -E 'call |imul |3d96fe|3d970[34567]|3d971b'
dump 3913a29 3913a75
dump 3913b4e 3913bc5
dump 3d3a760 3d3a92b|grep -E 'call|0x14|64dfb50'
dump 3ed26e0 3ed2802|grep -E 'eax|27(93|9a|9c|cc)'
dump 3ed4360 3ed463e|grep -E 'dec |movdqu'
dump 4715f30 4716066|grep -E 'call|cmp '
dump 3ed5ab0 3ed5dd6|grep -E 'dec |movdqu|shl '
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/pending-probe
python3 -B "$q/check.py"
