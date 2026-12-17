set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
v=research/work-items/RE-010-node115-nonce-ring-persistent-vectors
mkdir -p work
bash "$q/../pending-cleanup/replay.sh" >work/nonce-history
grep -E '^rustc |^GNU|^Python|test result|^\{' work/nonce-history
sha256sum "$b" "$s"/{Cargo.lock,lib.rs,nonce.rs,tests/nonce.rs} "$v"/{addresses,sequences}.tsv
(cd "$v" && grep -E '  (addresses|sequences).tsv$' MANIFEST.sha256|sha256sum -c -)
readelf -wf "$b" | grep -E 'pc=0*(54848e0|2c766e0|3be7e80|3ee6e80|3ec72b0|4228310|4228080)\.'
readelf -rW "$b" | grep -E '^0+64e(7ee8|7ef0|5ae8|6a80) '
dump(){ objdump -Mintel -d --start-address="0x$1" --stop-address="0x$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 2c766e0 2c767c9
dump 5484b99 5484c16
dump 3be7e80 3be7fb9
dump 4228310 4228458
dump 4228080 4228309
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/nonce-probe
python3 -B "$q/check.py"
