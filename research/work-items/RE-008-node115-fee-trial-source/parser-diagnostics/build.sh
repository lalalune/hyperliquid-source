set -eo pipefail
p=research/work-items/RE-008-node115-fee-trial-source
d=$p/parser-diagnostics
w=work/i3913
mkdir -p "$w"
rustc -vV; cargo -V; nm -V | head -1; python3 -V; python3 -c 'import capstone;print(capstone.__version__)'
sha256sum artifacts/node/115/hl-node
for i in a b; do
 (cd src/node115-fee-trial && CARGO_PROFILE_RELEASE_LTO=thin cargo test --locked --offline --release --test contract --target-dir "../../$w/$i-build" -- --test-threads=1)
 f=$(echo $w/$i-build/release/deps/contract-????????????????)
 sha256sum "$f"
 python3 "$d/replay.py" "$f" >$w/$i.log
done
cmp $w/{a,b}.log
sha256sum $w/{a,b}.log
