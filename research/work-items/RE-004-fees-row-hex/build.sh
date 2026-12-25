#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
h="$p/../RE-004-node115-token-info-writers/harness"
d=work/fees-row-hex
mkdir -p "$d"
rustc +1.95.0 -Vv
python3 - "$d" <<'PY'
from pathlib import Path
import sys
base = Path('research/work-items/RE-004-fees-user-row/user.rs').read_text()
base = base.replace('path = "../RE-', 'path = "../../research/work-items/RE-')
base = base.replace('    #[derive(Serialize)]\n    pub struct Address', '    pub struct Address')
base = base.replace("b'r' => pos += 23,", """b'r' => {
                            assert_eq!(&named[pos..pos+4], b"\\xd9\\x2a0x");
                            assert_eq!(named[pos+4..pos+44], b"07".repeat(20));
                            pos += 44
                        },""")
base += """
impl Serialize for record::Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut text, &self.0, false))
    }
}
"""
d = Path(sys.argv[1])
(d/'row.rs').write_text(base)
(d/'trim.rs').write_text(base.replace('&self.0, false', '&self.0, true'))
PY
for run in a b trim; do
    src=$d/row.rs
    deps=$run
    if [ "$run" = trim ]; then
        src=$d/trim.rs
        deps=b
    else
        cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
            --manifest-path "$h/Cargo.toml" --target-dir "$d/libs-$deps" >"$d/$run.log" 2>&1
    fi
    libs=$d/libs-$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator chrono rmp_serde hex_text; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    mkdir -p "$d/$run"
    rustc +1.95.0 "${args[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
        -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 \
        -Cllvm-args=-unswitch-threshold=150 -Csave-temps --out-dir "$d/$run" "$src"
    echo "$run"
    nm -SC "$d/$run"/user.user.*.o | grep ' T .*FeeRow as serde_core.*>::serialize::'
done
rustc +1.95.0 "${args[@]}" --test "$d/row.rs" -o "$d/tests"
"$d/tests" --test-threads=1 tests:: | sed -e 's/; finished in .*//' -e '/^$/d'
