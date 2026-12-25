set -eu
out=$1
src=research/work-items/RE-005-i3912-twap-convert
target=x86_64-unknown-linux-gnu
CARGO_PROFILE_RELEASE_LTO=off cargo +1.95.0 build -q --jobs 2 --release --offline --locked \
    --target "$target" --target-dir "$out" --manifest-path research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml -p alt-action-readers
deps="$out/$target/release/deps"
args=(--target "$target" --edition=2021 -Copt-level=3 -Ccodegen-units=16 -Clto=off
      -Coverflow-checks=on -Ldependency="$deps" -Ldependency="$out/release/deps")
for lib in serde serde_json rmp_serde node115_alt_trading_action_deserialize; do
    files=("$deps/lib$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
for mode in json rmp; do
    dir="$out/$mode"
    mkdir "$dir"
    python3 - "$dir/err.rs" <<'PY'
import sys
from pathlib import Path
variants = ['Large([u64;13])', 'Text(String)', 'Bytes([u8;20])', 'Wide(u128)']
variants.extend(f'Other{i}' for i in range(4, 418))
Path(sys.argv[1]).write_text('pub enum Error {' + ','.join(variants) + '}\n')
PY
    extra=()
    if [[ $mode == json ]]; then
        cp "$src/value.rs" "$dir/twap.rs"
        sed -e 's/s: \&mut String/s: String/' -e '/let s = std::mem::take(s);/d' "$src/decimal.rs" >"$dir/decimal.rs"
        extra+=(-Cllvm-args=-simplifycfg-sink-common=false)
    else
        cp "$src/"{decimal,twap}.rs "$dir/"
    fi
    rustc +1.95.0 "${args[@]}" --out-dir "$dir" --crate-type rlib "$dir/decimal.rs"
    rustc +1.95.0 "${args[@]}" "${extra[@]}" --out-dir "$dir" --crate-type lib --emit=obj --extern decimal="$dir/libdecimal.rlib" "$dir/twap.rs"
done
