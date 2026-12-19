#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
src=research/work-items/RE-008-node115-consensus-identity-batch-24/source
for kind in probe default_hint sixteen; do
    d=$1/$kind
    mkdir -p "$d"
    cp "$src"/{sink,rules}.rs "$d"
    # As in batch 14, let another user of address sorting own the long sort.
    echo 'pub fn sort_addresses(v: &mut Vec<Address>) { v.sort() }' >>"$d/rules.rs"
    python3 - "$src/node.rs" "$packet/hint.rs" "$kind" >"$d/node.rs" <<'PY'
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text()
for needle, replacement in [
    ('    #[inline]\n    pub fn keys<', '    pub fn keys<'),
    ("        type Item = (&'a K, &'a V);\n", "        type Item = (&'a K, &'a V);\n" +
     ('' if sys.argv[3] == 'default_hint' else Path(sys.argv[2]).read_text())),
    ('fn main() {', 'fn main() {\n    black_box(members as fn(&Validators, _) -> _);')
]:
    if text.count(needle) != 1:
        raise ValueError(needle)
    text = text.replace(needle, replacement)
print(text, end='')
PY
    cat "$packet/members.rs" >>"$d/node.rs"
    units=8
    if [[ $kind == sixteen ]]; then units=16; fi
    (
        cd "$d"
        mkdir out
        args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin --out-dir=out)
        for n in rules sink; do
            "${args[@]}" -Ccodegen-units=1 --crate-type=rlib "$n.rs"
        done
        "${args[@]}" -Csave-temps -Ccodegen-units="$units" --extern=rules=out/librules.rlib \
            --extern=sink=out/libsink.rlib -Clink-arg=-Wl,--unresolved-symbols=ignore-all node.rs
    )
done
