set -euo pipefail
base=de1e0571c7d5fed3afba1b809fb8c7155641b272
mkdir -p "$2"
git archive "$base" src/node115-oracle-nested-keys/src | tar -x -C "$2"
rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$2/src/node115-oracle-nested-keys/src/lib.rs" -O -o "$2/libkeys.rlib"
# The old interface lacks rejection and a literal error. Preserve the inputs.
sed -e 's/tables.dispatch_with_literal(/tables.dispatch(/' -e '/names.push/d' -e '/for (a,n) in names/d' -e '/let mut names/d' -e '/Error::Literal/d' "$1/main.rs" >"$2/main.rs"
rustc --edition=2024 -O "$2/main.rs" --extern node115_oracle_nested_keys="$2/libkeys.rlib" -o "$2/probe"
for x in "$2" "$1"; do "$x/probe" | grep -E '^1 0 0 [78] 1 ' |cut -c1-60; done
