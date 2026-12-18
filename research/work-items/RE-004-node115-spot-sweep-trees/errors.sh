#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
# Stop before the six-unit build. Keep exactly the same sweep inputs.
source <(sed '/^p=$(dirname /d; /^args+=/,$d' "$p/check.sh")
unset RUSTFLAGS
model=research/work-items/RE-005-node115-error-drop-glue/candidate
sha256sum "$model"/{Cargo.toml,Cargo.lock,src/tags.rs}
# Supply the observed size and alignment using a non-owning layout
# carrier in tag zero. Do not infer the contents of that variant.
sed 's/E0(\[u64; 11\])/E0([u128; 6])/' "$model/src/tags.rs" >"$h/src/tags.rs"
sed -n '/^#\[global_allocator\]/,+1p' "$h/src/lib.rs" >"$h/src/main.rs"
cat "$h/probe/main.rs" >>"$h/src/main.rs"
sed -i '
/^#\[global_allocator\]/,+1d
/^#\[repr(u16, align(16))\]/,/^}/c\
mod fail { include!("tags.rs"); }\
use fail::Error as Failure;\
const _: () = {\
    assert!(size_of::<Failure>() == 112);\
    assert!(size_of::<Result<Removed, Failure>>() == 128);\
};
/^\/\/ Space for/,/^\/\/ The observed cleanup/d
s/Failure::Missing/Failure::E212/g
/black_box(sweep as/i\
    black_box(drop_in_place::<fail::Inner> as *const ());\
    black_box(drop_in_place::<std::io::Error> as *const ());\
    black_box(drop_in_place::<Failure> as *const ());
' "$h/src/lib.rs"
(cd "$h/src" && sha256sum lib.rs main.rs tags.rs)
python3 -B "$combined/miss.py"
for pass in a b; do
    dst="$out/$pass"
    cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
        --manifest-path "$model/Cargo.toml" --target-dir "$dst/target"
    d="$dst/target/x86_64-unknown-linux-gnu/release/deps"
    flags=(--target x86_64-unknown-linux-gnu --edition=2024 -Copt-level=3 -Cembed-bitcode=yes
           -Coverflow-checks=on -Ldependency="$d" -Ldependency="$dst/target/release/deps" -Awarnings)
    for lib in anyhow bytes rmp_serde serde serde_json tikv_jemallocator; do
        files=("$d/lib$lib"-*.rlib)
        test "${#files[@]}" = 1
        flags+=(--extern "$lib=${files[0]}")
    done
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=256 -Clto=thin --out-dir "$dst" \
        --crate-type rlib --crate-name twap_views "$h/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=16 -Clto=thin -Csave-temps --out-dir "$dst" \
        --extern twap_views="$dst/libtwap_views.rlib" --crate-name view_probe "$h/src/main.rs"
    python3 -B "$packet/errors.py" "$dst"
done
for obj in "$out/a"/view_probe*twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$out/b/${obj##*/}"
done
echo "Both spot object builds agree"
source <(sed -n '/^sed -n /,/^echo .*>>.*lib.rs/p' "$s/check.sh" |
    sed '/^echo .*>>.*lib.rs/i cat "$packet/error-cases.rs" >>"$h/src/lib.rs"')
rustc +1.95.0 "${flags[@]}" -Clto=thin --test --crate-name twap_views "$h/src/lib.rs" -o "$dst/tests"
"$dst/tests" tests:: --test-threads=1
