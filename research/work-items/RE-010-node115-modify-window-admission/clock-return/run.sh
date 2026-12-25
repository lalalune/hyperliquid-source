set -euo pipefail
p=$(dirname "$0")
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$t" | grep -E 'pc=000000000(420bdc0|5591630)\.\.'
readelf -rW "$t" | grep '^00000000064e5130 .*R_X86_64_RELATIVE .*420bdc0$'
dump() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$t" | sed -E 's/ <.*>//'
}
dump 0x55916f4 0x559177a
dump 0x420bdc0 0x420bfab
w=$(mktemp -d work/clock-return.XXXXXX)
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
cargo rustc --locked --release --offline --manifest-path src/node115-base/Cargo.toml --target-dir "$w" --lib -- --emit=obj
d=$w/release/deps
deps=(-L dependency="$d" --extern chrono="$(echo "$d"/libchrono-*.rlib)")
for n in a b; do
    rustc --edition 2021 --crate-type lib -C overflow-checks=yes -O "${deps[@]}" --emit=obj="$w/$n.o",link="$w/libwindow.rlib" "$p/window.rs"
    objcopy -O binary -j '.text.*' "$w/$n.o" "$w/$n.bin"
    if objdump -r "$w/$n.o" | grep -A1 'RELOCATION RECORDS FOR \[.text'; then exit 1; fi
done
cmp "$w/a.bin" "$w/b.bin"
nm -S "$w/a.o" | grep advance
if [[ ${BASELINE:-0} == 1 ]]; then
    sha256sum src/node115-base/src/bucket_guard/period_counter.rs
    objcopy -O binary -j '.text.*PeriodCounter6record*' "$d"/node115_base-*.o "$w/base.bin"
fi
python3 - "$t" "$w" <<'PY'
import hashlib, pathlib, subprocess, sys
t, w = map(pathlib.Path, sys.argv[1:])
row = next(r.split() for r in subprocess.check_output(['objdump','-h',t],text=True).splitlines() if ' .text ' in r)
size, va, _, off = (int(x,16) for x in row[2:6])
assert va <= 0x420bdc0 < 0x420bfab <= va + size
target = t.read_bytes()[off+0x420bdc0-va:off+0x420bfab-va]
rebuilt = (w/'a.bin').read_bytes()
for name, body in [('target',target),('advance',rebuilt)]:
    print(name,len(body),hashlib.sha256(body).hexdigest(),body.hex())
assert rebuilt == target
print('two builds, 491/491 raw equal, masks none')
if (w/'base.bin').exists():
    old = (w/'base.bin').read_bytes()
    assert old
    print('foundation rebuild',len(old),hashlib.sha256(old).hexdigest(),old.hex(),'equal',old==target)
bad = bytearray(rebuilt)
bad[0x420bf87-0x420bdc0+2] ^= 1
assert bad != target
print('timestamp destination mutation rejected')
PY
rustc --edition 2021 --crate-name admission --crate-type lib -O src/node115-modify-window-admission/lib.rs -o "$w/libadmission.rlib"
rustc --edition 2021 -O "${deps[@]}" --extern window="$w/libwindow.rlib" --extern admission="$w/libadmission.rlib" "$p/pair.rs" -o "$w/pair"
"$w/pair"
