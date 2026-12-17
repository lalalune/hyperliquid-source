set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
s=src/bincode-fork
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" $s/{Cargo.lock,src/{de,lib,peers}.rs,tests/peer_set.rs} src/node115-peers-response-set/tests/corpus.tsv
for mode in dev release; do
 echo "$mode"
 cargo test --quiet --offline --locked --manifest-path "$s/Cargo.toml" --profile "$mode"|grep 'test result:'
done
for c in bincode-fork node115-peers-response-set; do
 cargo build --quiet --offline --locked --target-dir "$t/$c" --manifest-path src/$c/Cargo.toml
done
a=$t/bincode-fork/debug
r=$t/node115-peers-response-set/debug
rustc --edition 2024 "$p/compare.rs" -L dependency="$a/deps" -L dependency="$r/deps" --extern bincode_fork="$a/libbincode_fork.rlib" --extern node115_peers_response_set="$r/libnode115_peers_response_set.rlib" -o "$t/compare"
"$t/compare"
for i in a b; do
 rustc --edition 2024 --crate-type lib -O -C link-dead-code=yes --emit=obj "$s/src/peers.rs" -o "$t/$i.o"
done
cmp "$t/a.o" "$t/b.o"
sha256sum < "$t/a.o"
objdump -r "$t/a.o" | grep -A9 'RELOCATION.*PeerSet9from_wire17'
sed 's/std::mem::swap(later, kept);/\/\/ first wins/' "$s/src/peers.rs" > "$t/peers.rs"
cat >>"$t/peers.rs" <<'RS'
fn main(){
 let a = Peer{key:[1;4],value:2,flag:false};
 let b = Peer{value:3,flag:true,..a};
 assert_eq!(PeerSet::from_wire(vec![a,b]),PeerSet::Small([b].into()));
}
RS
rustc --edition 2024 "$t/peers.rs" -o "$t/control"
if "$t/control" >"$t/error" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$t/error"
python3 "$p/place.py" "$t/a.o"
