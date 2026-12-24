#!/bin/bash
# Controls on copies of the harness: sizes (decimal) of the Vec<Outcome> from_iter instances and of the
# FnMut call_mut shims in the linked binary.
# base: as committed (l1 at 16 codegen units)   cgu8, cgu5: l1 at 8 / 5 codegen units
# nodrop: Outcome with Option<[u64; 3]> in place of the four Option<Vec<[u8; 32]>> fields (same size, no drop glue)
# samemod: Outcome declared in module bole::order next to the closure instead of in its own module bole_out
# Target: from_iter 0x5b2eae0 / 0x5b31b30 are 873 B, the shim 0x5a31270 is 973 B. Usage: controls.sh OUT (a fresh directory)
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "$1")
for v in base cgu8 cgu5 nodrop samemod; do
    mkdir -p "$out/$v"; cp -r "$p/harness" "$out/$v/"
    h="$out/$v/harness"
    sed -i "s|\.\./\.\./\.\./\.\./src/|$root/src/|" "$h/Cargo.toml"
    sed -i "s|\.\./\.\./\.\./\.\./\.\./src/|$root/src/|" "$h/l1/Cargo.toml" "$h/one/Cargo.toml" "$h/bin/Cargo.toml"
    case $v in
        cgu8) sed -i "s/^codegen-units = 16$/codegen-units = 8/" "$h/Cargo.toml" ;;
        cgu5) sed -i "s/^codegen-units = 16$/codegen-units = 5/" "$h/Cargo.toml" ;;
        nodrop) sed -i "s/Option<Vec<\[u8; 32\]>>/Option<[u64; 3]>/" "$h/l1/src/bole_out.rs"; grep -q "u64; 3" "$h/l1/src/bole_out.rs" ;;
        samemod) python3 - "$h/l1/src" <<"PY2"
import sys
d = sys.argv[1]
out = open(d + "/bole_out.rs").read()
s = open(d + "/bole.rs").read()
a = "    pub use crate::bole_out::Outcome;\n"
assert a in s
open(d + "/bole.rs", "w").write(s.replace(a, "".join("    " + l + "\n" for l in out.splitlines())))
open(d + "/bole_out.rs", "w").write("pub use crate::bole::order::Outcome;\n")
PY2
        ;;
    esac
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$v/t" cargo +1.95.0 build --quiet --release --target x86_64-unknown-linux-gnu \
        --offline --locked --manifest-path "$h/Cargo.toml" >/dev/null 2>&1
    bin="$out/$v/t/x86_64-unknown-linux-gnu/release/hl_i3908_p02a_bin"
    echo "$v" from_iter $(nm -S "$bin" | grep "SpecFromIter.*from_iter" | cut -d" " -f2 | while read x; do printf "%d " 0x$x; done) call_mut $(nm -S "$bin" | grep "FnMut.*call_mut" | cut -d" " -f2 | while read x; do printf "%d " 0x$x; done)
done
