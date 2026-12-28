#!/usr/bin/env bash
# RE-001 #3906, RE-002 #11364. Compile only. No shell command from a probe is executed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet=$p/RE-002-i11364-unwind-sweep-foundation-tolerance
mkdir -p work
o=$(mktemp -d "$PWD/work/tolerance.XXXXXXXX")
echo "$o"
a=$p/RE-009-node115-abci-line-count-watch
lc=$p/RE-009-i3910-storage-dec24-file-line-count
flags=(-Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings)
rlib=(--crate-type=rlib --out-dir "$o" "${flags[@]}")
rustc +1.95.0 --edition=2018 "${rlib[@]}" --crate-name=anyhow --cfg std_backtrace --cfg 'feature="std"' --cfg 'feature="default"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs
rustc +1.95.0 --edition=2015 "${rlib[@]}" --crate-name=shlex --cfg 'feature="std"' --cfg 'feature="default"' src/node115-db/vendor/shlex-1.3.0/src/lib.rs
rustc +1.95.0 --edition=2021 "${rlib[@]}" --crate-name=jem_shim "$lc/harness/jem_shim.rs"
python3 -B "$p/RE-009-i3910-archive-dir32/generate.py" "$o/arch" selected
base=$o/arch/base
cp "$lc/harness/base/"{lib,word,build_mode}.rs "$base/"
sed -i 's/^static ARGUMENTS/pub(crate) static ARGUMENTS/' "$base/build_mode.rs"
sed -i '/^pub fn file_n_lines/i #[track_caller]' "$base/fu.rs"
# Both functions take a real caller location. Use the existing reader body
# and share the counter's LazyLock instead of a separate opaque count.
sed -n '/^#\[cfg(reader)\]/,/^\/\/\/ Stand-in for the function above/{/^#\[cfg(reader)\]/d;/^\/\/\//d;p;}' \
    "$a/probe/base.rs" >"$base/file_read.rs"
cat >>"$base/lib.rs" <<'RS'
pub mod file_read; pub use file_read::read_file_to_string;
use fu::file_n_lines;
#[inline(never)]
RS
sed -n '/^pub fn check_lines/,/^}/p' "$a/probe/base.rs" | \
    sed 's/LazyLock::force(\&ARGUMENTS)/std::sync::LazyLock::force(\&build_mode::ARGUMENTS)/' >>"$base/lib.rs"
sed -i '/^fn main() {/a\    b(base::check_lines as *const ());\n    b(base::read_file_to_string as *const ());' "$o/arch/main.rs"
cd "$o"
common=(--edition=2021 "${flags[@]}" -L . --extern anyhow=libanyhow.rlib --extern shlex=libshlex.rlib)
for n in 3 4 5; do
    mkdir "arch$n"
    rustc +1.95.0 "${common[@]}" --crate-type=rlib --crate-name=base -Ccodegen-units="$n" \
        --out-dir "arch$n" arch/base/lib.rs
    rustc +1.95.0 "${common[@]}" --crate-type=bin --crate-name=app -Clto=thin -Ccodegen-units=256 \
        -Csave-temps -Clinker=true --out-dir "arch$n" --extern jem_shim=libjem_shim.rlib \
        --extern "base=arch$n/libbase.rlib" arch/main.rs
done
cd - >/dev/null
python3 -B "$packet/replay.py" --objects "$o" "$@"
