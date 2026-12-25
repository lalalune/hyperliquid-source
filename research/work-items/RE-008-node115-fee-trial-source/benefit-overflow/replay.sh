set -euo pipefail
d=$(dirname "$0")
p=$(dirname "$d")
r=src/node115-fee-trial
mkdir -p work
w=$(mktemp -d work/benefit.XXXXXXXX)
rustc -V; cargo -V; gcc -dumpfullversion; objdump --version | head -1
sha256sum artifacts/node/115/hl-node "$r/lib.rs"
python3 "$p/verify.py" | cmp - "$p/verification.json"
python3 "$p/discount-lanes/static.py" | cmp - "$p/discount-lanes/static.log"
objdump -wd -Mintel --start-address=0x3c18754 --stop-address=0x3c18845 artifacts/node/115/hl-node
gcc -O2 -msse2 -fno-fast-math "$d/reference.c" -o "$w/ref"
"$w/ref" 0
"$w/ref" 1
mkdir "$w/trial" "$w/node115-daycount-date"
cp -r src/node115-daycount-date/{src,Cargo.toml} "$w/node115-daycount-date/"
cp "$r"/Cargo.* "$w/trial/"
for variant in before after repeat; do
    python3 - "$r/lib.rs" "$w/trial/lib.rs" "$variant" <<'PY'
from pathlib import Path
import hashlib, sys
src, dest, variant = sys.argv[1:]
s = Path(src).read_text()
if variant == 'before':
    s = s[:s.index('    // #115 3c187bb')] + '    if !(0..4).any(|i| original[i] - adjusted[i] > 0.0) {\n' + s[s.index('        return Outcome::Status(0x14b);'):]
    if hashlib.sha256(s.encode()).hexdigest() != '0e08740c4f21338d909ffd90f910f1dc11a281cf892c885f7b5b52726d724f64':
        raise ValueError('base mismatch')
Path(dest).write_text(s)
PY
    echo "$variant"
    cargo rustc -q --locked --offline --manifest-path "$w/trial/Cargo.toml" --release --target-dir "$w/$variant" -- --emit=obj
    l=$w/$variant/release/deps
    objdump -wdrC -Mintel "$l"/*trial*.o | sed -n '/<node115_fee_trial::start>:/,/^$/p' >"$w/$variant.asm"
    grep -v R_X86_64_ "$w/$variant.asm" | sha256sum
    if [[ $variant == repeat ]]; then
        cmp "$w/after.asm" "$w/repeat.asm"
        continue
    fi
    sed -n '/ a77:/,/movmskps /p' "$w/$variant.asm"
    rustc --edition=2021 -O "$d/probe.rs" -L dependency="$l" --extern node115_fee_trial="$(echo "$l"/libnode115_fee_trial*.rlib)" -o "$w/run"
    for mode in control single early; do
        for i in {0..3}; do
            expected=8
            if [[ $variant == before || $mode == control ]]; then expected=0; fi
            "$w/run" "$i" "$mode" | tee "$w/out"
            grep -q "overflow $expected$" "$w/out"
        done
    done
done
