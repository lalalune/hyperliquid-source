#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-outcome-5af5b00
out=$2
mkdir "$out"
d=$1/target/release/deps
args=()
for name in serde serde_json prims rethp hlevm ruint; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
sed 's/pub struct All {/pub struct All { pub outcomes: Calls<Address, Calls<ReadPrecompileInput, ReadPrecompileResult>>, /' \
     "$1/src/src/main.rs" > "$out/main.rs"
cat "$base/outcome.rs" >> "$out/main.rs"
# Model the iterator as an optional value with a known populated state.
# This changes LLVM's treatment of the unused iterator storage.
sed 's/inline(never)/inline/
    s/let it = match self {/let it = Some(match self {/
    /let it = Some(match self {/,/s.collect_seq(it)/ {
        s/^        };/        });/
        s/s.collect_seq(it)/s.collect_seq(it.unwrap())/
    }' "$base/pairs.rs" >> "$out/main.rs"
cat "$here/retain.rs" >> "$out/main.rs"
case ${3:-normal} in
    normal|test) ;;
    direct) sed -i 's/let it = Some(match self {/let it = match self {/
        /let it = match self {/,/s.collect_seq(it.unwrap())/ {
            s/^        });/        };/
            s/s.collect_seq(it.unwrap())/s.collect_seq(it)/
        }' "$out/main.rs" ;;
    *) exit 2 ;;
esac
common=(--edition=2021 --crate-name evm_ser -Copt-level=3 -Coverflow-checks=y
        -Ccodegen-units=3 -Clto=thin -Csymbol-mangling-version=v0 -Ldependency="$d" "${args[@]}")
rustc +1.95.0 --crate-type=bin --emit=obj "${common[@]}" "$out/main.rs" --out-dir "$out"
if [[ ${3:-} = test ]]; then
    cat "$here/tests.rs" >> "$out/main.rs"
    rustc +1.95.0 --test "${common[@]}" "$out/main.rs" -o "$out/tests"
    "$out/tests" nested_ --test-threads=1
fi
