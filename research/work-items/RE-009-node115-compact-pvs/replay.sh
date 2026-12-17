set -euo pipefail
export LC_ALL=C
p=research/work-items/RE-009-node115-compact-pvs
b=artifacts/node/115/hl-node
echo "RE-009 #3923 bash $p/replay.sh"
uname -sm
rustc +1.95.0 -V
cargo +1.95.0 -V
objdump --version | head -1
sha=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
echo "$sha  $b" | sha256sum -c -
echo "$sha"
readelf -rW "$b" | grep -E '^0+(64a84(e8|f0)|646538[08]|64828e[08]|6484b4[08]|64df4f8) '
span() {
    objdump -Mintel -d --insn-width=12 --start-address=0x$1 --stop-address=0x$2 "$b" |
        sed -En '/^ [0-9a-f]+:/ {s/ <.*//; s/[[:space:]]+/ /g; s/^ //; p;}'
}
span 54811d4 54811e6
span 4e34f75 4e34f84
span 544269d 54426bb
span 35c3150 35c318d
span 46f53f0 46f542d
span 35c31a0 35c31fe
span 46f5490 46f54f5
span 41ae28e 41ae3ad
span 14197ef 1419802
span 141989b 14198ac
span 14199b0 14199f0
span 41ad060 41ad066
span 141a13f 141a152
span 141a1eb 141a1fc
span 41d6980 41d698c

d=work/pvs
cargo +1.95.0 build -q --locked --offline --manifest-path src/node115-abci/Cargo.toml --target-dir "$d"
compile_probe() {
    rustc +1.95.0 --test --edition 2024 "$1" -L dependency="$d/debug/deps" \
        --extern node115_abci="$d/debug/libnode115_abci.rlib" -o "$d/test"
}
compile_probe "$p/pvs.rs"
"$d/test" --nocapture --test-threads=1
# Shift both source words one byte in a disposable copy.
sed 's/0x4240\.\.0x4250/0x4241..0x4251/' "$p/pvs.rs" > "$d/shift.rs"
compile_probe "$d/shift.rs"
status=0
"$d/test" --exact compact > "$d/shift.log" 2>&1 || status=$?
sed '${/^$/d;}' "$d/shift.log"
test "$status" = 101
grep -q 'left: "' "$d/shift.log"
