#!/bin/bash
set -eu
d=research/work-items/RE-004-i3908-b9-price-band-and-average
p=$d/table-chain
q=$(dirname "$0")
z=work/i3908/state-search
mkdir -p "$z"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
# Reuse the exact locked joint harness. Inline only the forwarding function.
sed -e '/^p=/c p=research/work-items/RE-004-i3908-b9-price-band-and-average/table-chain' \
    -e '/^for i in/i sed -i "s/inline(never)/inline(always)/" "$w/smallmap.rs"\nsha256sum "$w/smallmap.rs"' \
    -e '/^python3/,$d' "$p/build.sh" > "$z/compile.sh"
bash "$z/compile.sh"
# Follow both direct calls by their actual symbols. Compare the additional FDE
# with the same unmasked loop and require distinct key widths.
sed -e '/^    return state, default, resolver, get(sym)/c\    key = state[2][0][3]\n    assert "binary_search_by" in key and key != sym\n    return state, default, resolver, get(sym), get(key)' \
 -e 's/resolver, deque = read/resolver, deque, wide = read/' \
 -e 's/resolver, deque) == read/resolver, deque, wide) == read/' \
 -e 's/search: "smallmap6search"/search: wide[0]/' \
 -e '/^    (0x4556c50/a\    (0x455cb20, 0x455cc3c, wide, []),' \
 "$p/check.py" > "$z/check.py"
cat "$q/width.py" >> "$z/check.py"
python3 -B "$z/check.py"
cat "$p/cases.rs" "$q/wrapped.rs" >> work/i3908/joint/harness/l1/src/leverage.rs
CARGO_TARGET_DIR="$PWD/work/i3908/joint/tests" cargo +1.95.0 test --offline --locked \
 --manifest-path work/i3908/joint/harness/l1/Cargo.toml --lib chain_tests
