#!/bin/bash
set -eu
e=$(dirname "$0")
d=$e/../info-api-role-put
h=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16
t=$(mktemp -d work/recency.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo 'RE-012 #3921 #115 Linux x86-64'
sha256sum "$b" "$h/Cargo.lock" "$d/lib.rs"
rustc +1.95.0 -V
objdump --version | head -1
grep -E '^0x(2969e50|29c0280|2a436e0|2a5d0f0|24a61a0|24a5e80)\b' work/index/node-115-fde.tsv
for range in 2969f15:2969f28 2969faa:2969fcc 29c02f4:29c02ff 2a43738:2a43777 2a437ef:2a43841 2a43900:2a4394d 2a43a32:2a43a56 2a43aa3:2a43aba 2a5d152:2a5d174 2a5d30d:2a5d33c 2a5d37c:2a5d393 24a61a0:24a62ce 24a5eb8:24a5edf 24a6047:24a6077 24a6128:24a6157; do
    objdump -d -Mintel --insn-width=16 --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" | sed -n '/^ /p' | sed 's/ <.*//;s/[[:blank:]]*$//'
done
cargo +1.95.0 build --offline --release --locked --manifest-path "$h/Cargo.toml" --target-dir "$t" -p lru
cp "$e/check.rs" "$t/"
for mode in original promote evictee newest; do
    cp src/info-api/src/role_cache.rs "$t/"
    cp "$d/lib.rs" "$t/reference.rs"
    case "$mode" in
        promote) sed -i 's/peek(\&model, \&k)/model.get(\&k).copied()/1' "$t/check.rs"
                 sed -i '/for i in 0..4/,/^ *}/s/model.get(\&k).copied()/peek(\&model, \&k)/' "$t/check.rs";;
        evictee) sed -i 's/cache.put(key, value)/cache.push(key, value).map(|pair|pair.1)/' "$t/reference.rs";;
        newest) sed -i 's/entries.oldest.unwrap()/entries.newest.unwrap()/' "$t/role_cache.rs";;
    esac
    rustc +1.95.0 --edition=2021 -O "$t/check.rs" -L dependency="$t/release/deps" --extern lru="$(echo "$t"/release/deps/liblru-*.rlib)" -o "$t/probe"
    echo "$mode"
    result=$("$t/probe" 2>"$t/stderr") && rc=0 || rc=$?
    echo "$result"
    if [ "$mode" = original ]; then
        test "$rc" = 0
    else
        test "$rc" = 101
        grep -Eq ', [1-9][0-9]* differences$' <<<"$result"
    fi
    cp "$e/check.rs" "$t/"
done
