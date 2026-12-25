#!/bin/bash
# Controls on copies of the harness: sizes (hex) of the Vec<u64> from_iter instances and of the
# out-of-line predicate (FnMut call_mut) in the linked binary.
# base: as committed (l1 at 5 codegen units)   cgu8, cgu16: l1 at 8 / 16 codegen units
# deque: collect straight into VecDeque<u64> instead of collect::<Vec<u64>>().into()
# noreborrow: pass accounts instead of &*accounts (the closure then captures &&u64)
# Target: from_iter 0x5b7f350 is 0x3db (987) B, predicate 0x59442e0 is 0xe1 (225) B. Usage: controls.sh OUT (a fresh directory)
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "$1")
for v in base cgu8 cgu16 deque noreborrow; do
    mkdir -p "$out/$v"; cp -r "$p/harness" "$out/$v/"
    h="$out/$v/harness"
    sed -i "s|\.\./\.\./\.\./\.\./src/|$root/src/|" "$h/Cargo.toml"
    sed -i "s|\.\./\.\./\.\./\.\./\.\./src/|$root/src/|" "$h/l1/Cargo.toml" "$h/one/Cargo.toml" "$h/bin/Cargo.toml"
    case $v in
        cgu8) sed -i "s/^codegen-units = 5$/codegen-units = 8/" "$h/Cargo.toml" ;;
        cgu16) sed -i "s/^codegen-units = 5$/codegen-units = 16/" "$h/Cargo.toml" ;;
        deque|noreborrow) python3 - "$h/l1/src/sweep.rs" "$v" <<"PY2"
import sys
f, v = sys.argv[1], sys.argv[2]; s = open(f).read()
a, b = {"deque": ("        .collect::<Vec<u64>>()\n        .into();\n", "        .collect();\n"),
        "noreborrow": ("(*asset, &*accounts)", "(*asset, accounts)")}[v]
assert a in s
open(f, "w").write(s.replace(a, b))
PY2
        ;;
    esac
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$v/t" cargo +1.95.0 build --quiet --release --target x86_64-unknown-linux-gnu \
        --offline --locked --manifest-path "$h/Cargo.toml" >/dev/null 2>&1
    bin="$out/$v/t/x86_64-unknown-linux-gnu/release/hl_i3908_p02a_bin"
    echo "$v" from_iter $(nm -S "$bin" | grep "SpecFromIter.*from_iter" | cut -d" " -f2) call_mut $(nm -S "$bin" | grep "FnMut.*call_mut" | cut -d" " -f2)
done
