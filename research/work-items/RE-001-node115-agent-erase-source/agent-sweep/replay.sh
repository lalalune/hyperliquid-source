set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
bash "$q/../nonce-sweep/replay.sh" >work/agent-history
grep -E '^rustc |^GNU|^Python|test result|^\{' work/agent-history
sha256sum "$b" "$s"/{Cargo.lock,tracker.rs,lib.rs,tests/sweep.rs}
readelf -wf "$b"|grep -E 'pc=0*(2bdf8f0|3be7fc0|3ed36d0|3ed3100|3ed39c0|3d97a90|3d97260|3da7d60|3d973d0|4716520|3ed2380|3900b00|3900d60|3ee6fb0)\.'
readelf -rW "$b"|grep -E '^0+64(e7900|e7908|e0f70|e0f78|e0aa0|dfb50) '
dump(){ objdump -Mintel -d --start-address="0x$1" --stop-address="0x$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 2be3e9c 2be3ed3
dump 2be3fef 2be4088
dump 2be4139 2be414f
dump 3be7fc0 3be847a
dump 3ed36d0 3ed36f5
dump 3ed3100 3ed3125
dump 3ed39c0 3ed39ed
dump 3d97a90 3d97ba7
dump 3d97d70 3d97df0
dump 3d97ed0 3d97f29
dump 3d97260 3d9733c
dump 3da7d60 3da80ce
dump 3d973d0 3d97647
dump 4716520 47166c5|grep -E '47165[23456]|call|ret'
dump 3ed2380 3ed2479|grep -E 'eax|pcmpeq|ret'
dump 3ee6fb0 3ee7070|grep -E 'pcmpeq|movdqu|0x18'
dump 3900b00 3900ba5
dump 3900d60 3900e30
for va in 458e08 4679d0; do objdump -s --start-address=0x$va --stop-address=$((0x$va+12)) "$b"; done | sed 's/ *$//'
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/expiry-probe
python3 -B "$q/check.py"
