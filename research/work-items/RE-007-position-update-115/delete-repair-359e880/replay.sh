#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$s"/{Cargo.lock,src/tree.rs} "$p"/{probe.rs,check.py,replay.sh}
rustc -V; cargo -V; objdump -v|head -1; python3 -V
python3 -c 'import capstone;print(capstone.__version__)'
t=$(mktemp -d work/risk.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(352fcb0|352f500|34af540|35255d0|3903700|35b8800|359e880|3ce5cf0|4205f50)\.' |tee "$t/fde"
python3 "$p/check.py" "$t/fde"
for pair in 42061db:42061e0 3ce5d17:3ce5d1c 39037b2:3903848 35b88fe:35b89d0 359e880:359eb07 34af540:34af61b 34afa3c:34afa6a; do
    objdump -dw -Mintel --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" "$b"
done
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
cp "$p/probe.rs" "$s/src/tree.rs" "$t/"
build(){
    rustc --edition 2024 -Aunused "$@" "$t/probe.rs" -o "$t/probe"
}
for profile in dev release; do
    echo "$profile"
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet
    if [[ $profile == dev ]];then build;else build -O;fi
    "$t/probe"
done
for edit in 's/l + r < CAPACITY/l + r <= CAPACITY/' 's/edge.saturating_sub(1)/0usize/' 's/self.child(left, self.count(left))/self.child(left, 0)/';do
    sed "$edit" "$s/src/tree.rs" >"$t/tree.rs"
    build -O
    if "$t/probe" >"$t/out" 2>"$t/error";then exit 1;fi
    echo "Rejected $edit"
    sed -n '3p' "$t/error"
done
