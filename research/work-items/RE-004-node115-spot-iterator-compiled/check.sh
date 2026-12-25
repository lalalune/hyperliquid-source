#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-node115-spot-iterator-compiled
out=$(mktemp -d work/spot-iterator.XXXXXXXX)
echo "RE-004 #3908 static rebuild 0x22b3d40, 0x2315e80 and 0x2313440"
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -Vv
python3 -c 'import capstone, elftools, platform; print(platform.python_version(), capstone.__version__, elftools.__version__)'
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
rustc +1.95.0 --remap-path-prefix "$p/=" --edition=2021 -O --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b;do
    mkdir "$out/$pass"
    rustc +1.95.0 --remap-path-prefix "$p/=" --edition=2021 -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 -Csave-temps -Copt-level=3 -Coverflow-checks=yes --out-dir "$out/$pass" "$p/probe.rs"
    python3 -B "$p/census.py" "$out/$pass" "$@"
    set --
done
for obj in "$out/a"/probe.probe*.rcgu.o; do
    cmp "$obj" "$out/b/${obj##*/}"
    echo "identical ${obj##*/} $(sha256sum "$obj" | cut -d' ' -f1)"
done
# Independent failure modes. A wrong row stride must fail the code comparison.
# A wrong side selector can leave the outer body unchanged.
mkdir "$out/bad"
cp -r "$p/l1" "$out/bad/l1"
cp -r "$p/l1" "$out/l1"
sed 's/Vec<\[u64; 4\]>/Vec<[u64; 3]>/g' "$p/probe.rs" > "$out/bad/probe.rs"
rustc +1.95.0 --remap-path-prefix "$p/=" --edition=2021 -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 -Csave-temps -Copt-level=3 -Coverflow-checks=yes --out-dir "$out/bad" "$out/bad/probe.rs"
if python3 -B "$p/census.py" "$out/bad" >"$out/wrong-stride" 2>&1; then
    echo 'accepted 24-byte row' >&2
    exit 1
fi
grep -E '^ValueError: (STT_FUNC extent|instruction starts|unmasked differences)$' "$out/wrong-stride"
sed 's/(!s.side) as usize/s.side as usize/' "$p/probe.rs" > "$out/wrong.rs"
rustc +1.95.0 --remap-path-prefix "$p/=" --edition=2021 -O --test "$out/wrong.rs" -o "$out/reversed"
if "$out/reversed" tests::order_filter --exact >"$out/wrong-side" 2>&1; then
    echo 'accepted reversed side' >&2
    exit 1
fi
grep 'test tests::order_filter .* FAILED' "$out/wrong-side"
# An equivalent fused filter_map can have the right size and wrong instructions.
mkdir "$out/fused"
cp -r "$p/l1" "$out/fused/l1"
sed '/^            \.filter(move/,+1c\            .filter_map(move |s| (pair[(!s.side) as usize] == ctx).then_some((index, s.id)))' "$p/probe.rs" > "$out/fused/probe.rs"
rustc +1.95.0 --remap-path-prefix "$p/=" --edition=2021 -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 -Csave-temps -Copt-level=3 -Coverflow-checks=yes --out-dir "$out/fused" "$out/fused/probe.rs"
python3 -B - "$p" "$out/fused" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import census as c
im = c.base.ref.x.load_image(expected=c.DIGEST)
with next(Path(sys.argv[2]).glob("probe.probe*cgu.1.rcgu.o")).open("rb") as fd:
    obj = c.ELFFile(fd)
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "and_then_or_clear" in s.name]
    body = sec.data()
    va, end = im.exact_fde(c.POLL)
    c.check(len(body) == end-va, "fused extent")
    rel = c.base.references(obj, sec.name[6:])
    c.check(len(rel) == 21, "fused relocations")
    skip = {off+i for off in rel for i in range(4)}
    diff = [hex(i) for i, (a, b) in enumerate(zip(body, c.read(im, va, len(body)), strict=True))
            if i not in skip and a != b]
    c.check(len(diff) == 23, "fused residual")
    print("fused filter_map", len(body), c.sha(body), "non-relocation differences", diff)
PY
