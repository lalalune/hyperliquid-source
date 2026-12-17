set -eu
w=work/match3919
mkdir -p "$w"/{src,tests}
d=$CARGO_TARGET_DIR/debug/deps
sed 's|^use exchange::perp_match_size;$|#[path = "../src/perp_match_size.rs"]\nmod perp_match_size;|' \
    src/exchange/tests/perp_match_size.rs > "$w/tests/perp_match_size.rs"
for field in 'position.unsigned_abs()' maker.first taker.first taker.second; do
    echo "$field < lots -> $field <= lots"
    sed "s/$field < lots/$field <= lots/" src/exchange/src/perp_match_size.rs > "$w/src/perp_match_size.rs"
    args=()
    for crate in exchange node115_assets node115_fees; do
        libs=("$d"/lib"$crate"-*.rlib)
        test "${#libs[@]}" -eq 1
        args+=(--extern "$crate=${libs[0]}")
    done
    rustc --edition=2021 --test "$w/tests/perp_match_size.rs" -L dependency="$d" "${args[@]}" -o "$w/control"
    if "$w/control" --test-threads=1 > "$w/$field.log"; then exit 1; fi
    grep -E 'FAILED$|^  left:|^ right:|^test result:' "$w/$field.log"
done
