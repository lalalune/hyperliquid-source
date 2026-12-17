set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,tables,decimal,oracle,admission}.rs,tests/registration_pair.rs}
readelf -wf "$b" | grep -E 'pc=0*(447d760|446af70|38b3f90|43cd590|167fa70)'
readelf -Wr "$b" | grep -E '^0*(64df720|64df6e8|64df9f8) '
objdump -s --start-address=0x434aac --stop-address=0x434ab0 "$b" | sed 's/ *$//'
for r in 38b3fca:38b4064 446afc0:446afee 447d85c:447d8dd 43cd590:43cd5a4; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
d=$(mktemp -d work/dex-prefix.XXXXXX)
base=10aa66a615edacedb78801a887d75ac31d444131
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cp "$s/tests/registration_pair.rs" "$d/$s/tests/"
reject() {
    if cargo test -q --locked --offline --manifest-path "$d/$s/Cargo.toml" --test registration_pair >"$d/out" 2>&1; then exit 1; fi
    grep -E 'FAILED|left:|right:|test result:' "$d/out"
}
echo baseline
reject
for flags in '' '--release'; do
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" $flags
done
cp "$s/src/registry.rs" "$d/$s/src/"
cp "$s"/src/registry/{oracle,admission}.rs "$d/$s/src/registry/"
echo full_name
sed -i 's/schema.name.as_str()/schema.full_name.as_str()/' "$d/$s/src/registry/oracle.rs"
reject
