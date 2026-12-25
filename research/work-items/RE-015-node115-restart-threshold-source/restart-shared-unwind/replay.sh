set -euo pipefail
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
w=work/i3927dec/owner-replay
mkdir -p "$w"
echo 'RE-012 i3927 restart worker shared drop #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{comparison/owners.rs,comparison/task.rs,src/child.rs,Cargo.lock}
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wf "$b" | grep -A1 -E '^(0072c1c8|0033f590) '
readelf -Wr "$b" | grep -E '^00000000064df(dc0|4a0) ' | tee "$w/slots"
objdump -wd -Mintel --start-address=0x5ce8580 --stop-address=0x5ce8618 "$b"
objdump -wd -Mintel --start-address=0x5ce7e00 --stop-address=0x5ce7e50 "$b"
for run in a b; do
  dir="$w/$run"
  mkdir -p "$dir"
  rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --emit=obj --out-dir "$dir" "$c/comparison/owners.rs"
  files=("$dir"/owners.owners*-cgu.0.rcgu.o)
  test "${#files[@]}" = 1
  o=${files[0]}
  objdump -h "$dir"/owners.owners*.o | grep -E 'text.*(drop_slow|Weak)'
  for name in Weak drop_slow; do
    sec=$(objdump -h "$o" | awk -v n="$name" '/\.text.*(drop_in_place|drop_slow)/ && index($2,n){print $2}')
    objcopy -O binary -j "$sec" "$o" "$dir/$name"
    objdump -r -j "$sec" "$o" | awk '/R_X86_64/{print $1,$2,$3}' > "$dir/$name.rel"
    sha256sum "$dir/$name"{,.rel}
  done
  objcopy -O binary -j ".gcc_except_table.${sec#.text.}" "$o" "$dir/lsda"
  sha256sum "$dir/lsda"
done
for part in {Weak,drop_slow}{,.rel} lsda; do cmp "$w/a/$part" "$w/b/$part"; done
python3 - "$w" "$b" <<'PY'
from pathlib import Path
from hashlib import sha256
import struct, sys

assert __debug__
w = Path(sys.argv[1])
b = Path(sys.argv[2]).read_bytes()
slots = {}
for line in (w/'slots').read_text().splitlines():
    address, _, kind, dest = line.split()
    assert kind == 'R_X86_64_RELATIVE'
    slots[int(address, 16)] = int(dest, 16)
assert slots == {0x64dfdc0: 0x5ce8580, 0x64df4a0: 0x635de30}
for site in [0x2aaf71a, 0x2aaf759, 0x2aaf797]:
    op = b[site-4096:site-4096+6]
    assert op[:2] in (b'\xff\x15', b'\xff\x25')
    slot = site+6+struct.unpack_from('<i', op, 2)[0]
    assert slot == 0x64dfdc0
    print(hex(site), op.hex(), hex(slot), hex(slots[slot]))


def check(code):
    mask = set()
    assert len(code) == size == len(src)
    for pos, dest in expected.items():
        assert src[pos:pos+4] == bytes(4)
        assert start+pos+4+struct.unpack_from('<i', code, pos)[0] == dest
        mask.update(range(pos, pos+4))
    diff = [i for i, v in enumerate(code) if src[i] != v]
    assert set(diff) <= mask
    return diff


for name, off, start, expected in [
    ('drop_slow', 0x72c1c8, 0x5ce8580, {120: 0x64df4a0, 140: 0x5ce7e00, 148: 0x63f0a50}),
    ('Weak', 0x33f590, 0x5ce7e00, {75: 0x64df4a0}),
]:
    p = 0xca6ed8 + off + 8
    pc, size = struct.unpack_from('<iI', b, p)
    assert p + pc == start
    src = (w/'a'/name).read_bytes()
    target = b[start-4096:start-4096+size]
    print(name, hex(start), hex(start+size))
    for code in [src, target]:
        print(sha256(code).hexdigest(), code.hex())
    if name == 'drop_slow':
        assert b[p+8] == 4
        eh = p+9+struct.unpack_from('<i', b, p+9)[0]
        lsda = (w/'a/lsda').read_bytes()
        assert lsda == b[eh:eh+16] == bytes.fromhex('ffff010928028201002a6e0000000000')
        assert target[40:42] == bytes.fromhex('ffd0')
        print('LSDA', hex(eh), lsda.hex(), 'landing', hex(start+130))
    lines = (w/'a'/(name+'.rel')).read_text().splitlines()
    assert [int(row.split()[0],16) for row in lines] == list(expected)
    for line in lines:
        at, kind, sym = line.split()
        i = int(at,16)
        assert sym.endswith('-0x0000000000000004')
        if expected[i] == 0x64df4a0:
            assert kind == 'R_X86_64_GOTPCREL' and sym.startswith('_rjem_sdallocx-')
            assert src[i-2:i] == b'\xff\x25'
        else:
            assert kind == 'R_X86_64_PLT32' and src[i-1] == 0xe8
            assert ('Weak' if i == 140 else '_Unwind_Resume') in sym
        print(line, '=>', hex(expected[i]))
    diff = check(target)
    print('raw equal', size-len(diff), '/', size, 'diffs', diff, 'outside relocations 0')
    for pos in [0, *expected]:
        bad = bytearray(target)
        bad[pos] ^= 1
        try:
            check(bad)
        except AssertionError:
            print('rejected corruption', pos)
        else:
            raise AssertionError('corruption accepted')
PY
