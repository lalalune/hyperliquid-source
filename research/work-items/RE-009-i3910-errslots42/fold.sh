#!/usr/bin/env bash
# Compile the independent I/O graph, link symbols only, and check function identities.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$PWD
scratch=$(cd "${1:?errors41 outputs}" && pwd)
deps=$scratch/control/main
dir=$scratch/typed-io
mkdir "$dir"
cp research/work-items/RE-009-i3910-thin39/adapter.rs "$dir/allocator.rs"
echo '#[global_allocator] static ALLOCATOR: Jemalloc = Jemalloc;' >>"$dir/allocator.rs"
sed -e 's/^#\[cfg(jem)\]/extern crate jem_abi;\n#[cfg(jem)]/' \
    -e '/Report::msg\|TryFromIntError\|Report::new::<std::fmt\|Report::new::<shlex/d' \
    "$scratch/driver.rs" >"$dir/driver.rs"
cat >>"$dir/driver.rs" <<'RUST'
mod retain {
    #[no_mangle]
    pub fn keep_payload() {
        std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    }
}
RUST
(
    cd "$dir"
    opts=(-Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1 --cap-lints=allow \
          "--remap-path-prefix=$root=/checkout" --edition=2021)
    rustc +1.95.0 "${opts[@]}" -Ccodegen-units=16 -Cembed-bitcode=yes --crate-name jem_abi \
        --crate-type rlib allocator.rs
    rustc +1.95.0 "${opts[@]}" --crate-type=staticlib -Clto=thin -C codegen-units=2 \
        --extern jem_abi=libjem_abi.rlib --extern "shlex=$deps/libshlex.rlib" \
        --extern "anyhow=$deps/libanyhow.rlib" driver.rs
    sha256sum allocator.rs driver.rs libdriver.a
    mapfile -t objects < <(ar t libdriver.a | grep -E '^driver[.]driver[.].*rcgu[.]o$')
    test "${#objects[@]}" = 2
    ar x libdriver.a "${objects[@]}"
    lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
    "$lld" -flavor gnu --version
    ld.gold --version | sed -n '1p'
    for icf in none safe all; do
        flags=(-shared -Bsymbolic --gc-sections --icf="$icf" -u hold_constructors -u keep_payload)
        "$lld" -flavor gnu --emit-relocs --no-relax --threads=1 "${flags[@]}" \
            -o "lld-$icf.so" driver.driver.*.o
        ld.gold --eh-frame-hdr "${flags[@]}" -o "gold-$icf.so" driver.driver.*.o
    done
)
python3 -B "$here/linked42.py" "$dir" "$scratch/linked.json"
cmp "$here/linked.json" "$scratch/linked.json"

