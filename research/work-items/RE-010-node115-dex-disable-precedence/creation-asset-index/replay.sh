#!/bin/bash
set -euo pipefail
base=5e1afe2f317a1f9897a21c2d120e9c26db744618
b=artifacts/node/115/hl-node
s=src/dex-registry
echo "RE-004 #3920 Linux x86-64 #115 base $base"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/registry/oracle.rs,tests/registration_pair.rs}
cargo +stable -V
rustc +stable -Vv
objdump --version | head -1
readelf --version | head -1
readelf -wf "$b" | grep -E 'pc=0*(4469de0|447edf0|3c41b70|3c43300|447d760|446bf60|3c42130)'
readelf -Wr "$b" | grep -E '^0*(64eaaa0|64e9658|64e9660|64df508|64e69b8) '
objdump -s --start-address=0x451d40 --stop-address=0x451d50 "$b"
for r in 4469e41:4469e4f 4469e90:4469e93 4469ec1:4469eca 446a3fc:446a415 446a4df:446a4ee \
    446a54b:446a559 446a673:446a6dc 447ee01:447ee15 447efec:447f06b \
    3c41b81:3c41b96 3c41bd7:3c41bef 3c41d08:3c41d14 3c41d45:3c41d69 \
    3c41e3b:3c41e8d 3c41ec7:3c41efd 3c4330e:3c4331a 3c433ac:3c433d6 \
    447f2a7:447f2b6 447f2ea:447f2f1 447f3f7:447f410 447f447:447f4d9 447f4e5:447f50b 447f235:447f247 447f551:447f56a \
    447f60f:447f622 447f695:447f6d5 447d771:447d783 447da0f:447da5c 3c422f9:3c42322 446bfab:446bfca 446c17d:446c1ba; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" | grep '^ '
done
d=$(mktemp -d work/creation-index.XXXXXX)
git archive "$base" "$s" src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cp "$s/tests/registration_pair.rs" "$d/$s/tests/"
reject() {
    echo "$1"
    if cargo +stable test -q --locked --offline --manifest-path "$d/$s/Cargo.toml" \
        --target-dir "$d/control" --test registration_pair creation_ >"$d/$1" 2>&1; then
        exit 1
    fi
    grep -F "$2" "$d/$1"
    if [[ $1 != before ]]; then
        grep -A2 '^assertion ' "$d/$1"
    fi
}
reject before 'error[E0599]: no associated function or constant named `for_creation`'
for flag in '' '--release'; do
    echo "cargo +stable test --locked --offline${flag:+ $flag}"
    cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$d/after" $flag >"$d/results"
    grep -E '^test (result:|creation_)' "$d/results"
done
f=$s/src/registry/oracle.rs
sed 's/input.flag_4d \& 1 != 0/input.flag_4d != 0/' "$f" >"$d/$f"
reject whole_byte 'creation_seeds_asset_indices_before_first_admission --- FAILED'
sed 's/(50, ())/(51, ())/' "$f" >"$d/$f"
reject wrong_key 'creation_seeds_asset_indices_before_first_admission --- FAILED'
sed 's/Pdi(input.perp_count)/Pdi(1)/' "$f" >"$d/$f"
reject fixed_index 'creation_at_last_admitted_pdi_starts_empty_with_one_custom_table --- FAILED'
