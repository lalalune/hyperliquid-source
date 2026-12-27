# build.sh OUT BYTES_SRC: compile bytes 1.11.1 (src/lib.rs of the crate) and probe.rs for the target; two rustc runs, nothing is executed
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$1; mkdir -p "$out"
flags="+1.95.0 --edition 2021 --target x86_64-unknown-linux-gnu --crate-type rlib -C opt-level=3 -C codegen-units=1 -C overflow-checks=on -C symbol-mangling-version=v0 --cap-lints allow"
rustc $flags --crate-name bytes --cfg 'feature="std"' --cfg 'feature="default"' --emit link,obj --out-dir "$out" "$2/src/lib.rs"
rustc $flags --crate-name probe --emit obj --extern bytes="$out/libbytes.rlib" --out-dir "$out" "$here/probe.rs"
