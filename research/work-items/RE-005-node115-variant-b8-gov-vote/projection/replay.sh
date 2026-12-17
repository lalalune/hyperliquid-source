#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
p=$(dirname "$0")
b=artifacts/node/115/hl-node
w=work/3912/b8-projection
mkdir -p "$w"
echo "RE-005 #3912 / bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/action-wire/{Cargo.lock,src/user.rs,src/user/gov_vote.rs,tests/gov_vote.rs}
uname -sm
rustc --version
cargo --version
objdump --version | head -1
grep -E '^0x(36c3180|44f5790|46e5ab0|442fe20|1536a90|3703e90)\s' work/index/node-115-fde.tsv
readelf -SW "$b" | grep -E '\.(rodata|text) '
readelf -rW "$b" | grep -E '^0*(64e0ad8|64e8e38|64ea9f0) '
od -An -tx1 -j $((0x79b1e8)) -N4 "$b"
grep '^50[[:space:]]1[[:space:]]' research/work-items/RE-005-node115-action-signing/admission.tsv
grep '0x442fe20' research/work-items/action-wire-signing-digest-115/layouts.tsv
for range in 36c3180:36c31c6 36c33b2:36c3430 44f5790:44f58df \
    46e5ab0:46e5b22 46e5bf9:46e5c59 442fe20:442fe36 442ff51:442ff90 44300d3:4430114 \
    1536a90:1536ac9 1536baa:1536bb3 1536cc0:1536cc9 1536ecc:1536f29 \
    36c4cbb:36c4cdc 3703e90:3703ea9 36c4d2e:36c4d80 36c533c:36c5348; do
    objdump -d -Mintel --insn-width=10 --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" |
        grep -E '^ +[[:xdigit:]]+:'
done
echo 'After / action-wire integration and independent ELF probe'
args=(--offline --locked --manifest-path src/action-wire/Cargo.toml --target-dir "$w/target")
cargo test -q "${args[@]}" --test gov_vote -- --test-threads=1
cargo build -q "${args[@]}" --lib
rustc --edition=2021 --test -O -Dwarnings "$p/probe.rs" -o "$w/probe" \
    --extern action_wire="$w/target/debug/libaction_wire.rlib" -L dependency="$w/target/debug/deps"
"$w/probe" --nocapture --test-threads=1

# Compile the same test against the published baseline and corrupted copies.
base=6db0590d1e0349cead3be882449011d09258651d
tmp=$(mktemp -d "$w/controls.XXXXXX")
crate=$tmp/src/action-wire
git archive "$base" src/action-wire/{Cargo.toml,Cargo.lock,src} | tar -x -C "$tmp"
mkdir "$crate/tests"
cp src/action-wire/tests/gov_vote.rs "$crate/tests/"
ln -s "$PWD/research" "$tmp/research"
while read -r dep; do
    ln -s "$PWD/src/$dep" "$tmp/src/$dep"
done < <(awk -F'"' '/^name = / && $2 != "action-wire" { print $2 }' "$crate/Cargo.lock")
control() {
    local rc=0
    cargo test -q --offline --locked --manifest-path "$crate/Cargo.toml" \
        --target-dir "$tmp/target" --test gov_vote -- --test-threads=1 > "$tmp/result" 2>&1 || rc=$?
    test "$rc" = 101
}
echo "Before / $base"
control
grep '^error\[E0599\]: no method named .project_gov_vote_multisig' "$tmp/result"
cp src/action-wire/src/user.rs "$crate/src/"
for change in 's/reply\[0\] == 1/reply[0] != 0/' 's/reply\[8\.\.16\]/reply[7..15]/' 's/record\[72\.\.92\]/record[73..93]/'; do
    echo "Negative control $change"
    sed "$change" src/action-wire/src/user/gov_vote.rs > "$crate/src/user/gov_vote.rs"
    control
    grep -E '^(test result: FAILED|[a-z_]+ --- FAILED)' "$tmp/result"
done
