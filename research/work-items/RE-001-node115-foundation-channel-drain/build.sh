#!/usr/bin/env bash
# Build-only. Neither linked image is executed.
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes
vendor=src/net-utils/vendor/tokio-1.53.1/src
tree=$(cd "$vendor" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
test "${tree%% *}" = 07240eba555f1e42fa97da546836b9f561446b03d8bc29f7ee5463bf945ee9a5
out=work/re001-chan-drain
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" \
    cargo +1.95.0 build --offline --locked --release -j3 --manifest-path "$base/Cargo.toml" \
        --target-dir "$out/dependencies"
deps=$out/dependencies/release/deps
rlib() {
    set -- "$deps"/lib"$1"-*.rlib
    test "$#" = 1 && test -f "$1"
    printf '%s' "$1"
}
for mode in always inline repeat; do
    d=$out/$mode
    mkdir -p "$d"
    cp -R "$vendor" "$d/"
    cp "$packet"/{main,up}.rs "$d/"
    cat >>"$d/src/sync/mpsc/mod.rs" <<'RS'

#[doc(hidden)]
pub fn queue_pop<T>() -> *const () { list::Rx::<T>::pop as *const () }
pub fn channel_drop<T>() -> *const () {
    std::ptr::drop_in_place::<chan::Chan<T, unbounded::Semaphore>> as *const ()
}
RS
    hint=inline
    if [[ "$mode" == always ]]; then hint='inline(always)'; fi
    sed -i "/^impl<T, S> Drop for Chan<T, S> {/a\\    #[$hint]" "$d/src/sync/mpsc/chan.rs"
    flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ldependency="$deps" --out-dir="$d")
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib --crate-name=tokio \
        --cfg 'feature="sync"' --cfg 'feature="parking_lot"' --cfg 'feature="rt"' \
        --extern=parking_lot="$(rlib parking_lot)" --extern=pin_project_lite="$(rlib pin_project_lite)" \
        --cap-lints=allow "$d/src/lib.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type=rlib "$d/up.rs"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=8 -C llvm-args=-inline-threshold=300 \
        --extern=up="$d/libup.rlib" --extern=tokio="$d/libtokio.rlib" \
        --extern=tikv_jemallocator="$(rlib tikv_jemallocator)" -C link-arg=-Wl,--emit-relocs "$d/main.rs"
done
