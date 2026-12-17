set -euo pipefail
p=$(dirname "$0")
s=src/node115-agent-erase-state
d=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
t=research/work-items/RE-004-node115-nonce-key-decode/tracker-transfer
mkdir -p work
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum "$b" "$s"/{Cargo.toml,Cargo.lock,lib.rs,tracker.rs,tests/decoded.rs,tests/cases.tsv} "$d"/sequence/pending{.rs,/*.rs}
bash "$t/replay.sh" | cmp - "$t/offline.log"
python3 "$p/../verify.py" | tee work/decoded-verify
cmp work/decoded-verify "$p/../verification.json"
readelf -wf "$b" | grep 'pc=0*3be79a0\.'
objdump -Mintel -d --start-address=0x3be79a0 --stop-address=0x3be7e79 "$b" | grep -E '3be7(a65|b23|d01|d78|df2):'
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
args=(--manifest-path "$s/Cargo.toml" --offline --locked)
cargo +1.95.0 clippy "${args[@]}" --all-targets --all-features -- -D warnings
for opts in '' '--all-features' '--all-features --release'; do
    cargo +1.95.0 test "${args[@]}" $opts -- --test-threads=1 | sed -E 's/; finished in .*//'
done
cargo +1.95.0 build "${args[@]}" --release --features tracker --message-format=json >work/decoded-build.jsonl
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$p/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/l1-decoded
python3 "$p/check.py"
