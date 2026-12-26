#!/usr/bin/env bash
# RE-010 #3912. Build check_shares with a second cleanup in its compilation unit.
# Usage: bash share-siblings.sh NEW_DIRECTORY. No linking or execution of the harness.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base="$here/../RE-010-node115-builder-share-check"
out=${1:?fresh directory under work}
mkdir "$out"
out=$(cd "$out" && pwd)
rustc +1.95.0 -vV
for case in vec box; do
    cp -R "$base/harness" "$out/$case"
    if [[ $case == vec ]]; then
        name=visit_builder_shares
        cat >> "$out/$case/src/builder.rs" <<'RS'

#[inline(never)]
pub fn visit_builder_shares(shares: Vec<BuilderShare>, visit: fn(BuilderShare)) {
    for row in shares {
        visit(row);
    }
}
RS
    else
        name=with_builder_share
        cat >> "$out/$case/src/builder.rs" <<'RS'

#[inline(never)]
pub fn with_builder_share(row: Box<BuilderShare>, visit: fn(&BuilderShare)) {
    visit(&row);
}
RS
    fi
    sed -i "/^fn main() {/a\    black_box(builder::$name as fn(_, _));" "$out/$case/src/main.rs"
    # In both cases use the four-unit main profile of the original check.
    mapfile -t flags < <(python3 -c 'import json,sys
print(*json.load(open(sys.argv[1]))["builds"]["main"]["flags"],sep="\n")' "$base/cases.json")
    CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --release --offline --locked \
        --manifest-path "$out/$case/Cargo.toml" --target-dir "$out/$case/target" \
        -p builder_share_check -j2 -- -Csave-temps -Csymbol-mangling-version=v0 \
        -Clinker=true -Ccodegen-units=4 "${flags[@]}"
    mkdir "$out/$case/objects"
    cp "$out/$case/target/release/deps/"builder_share_check-*.builder_share_check.*.rcgu.o "$out/$case/objects/"
done
