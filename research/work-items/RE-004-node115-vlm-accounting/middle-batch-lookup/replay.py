"""Static row layout extraction and Rust fixture comparison. Run from repo root."""
import capstone as cs
import hashlib
from pathlib import Path
import struct
import subprocess

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 #115 fees', digest, 'capstone', cs.__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(subprocess.check_output(cmd.split(), text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(fde, lo, hi):
    delta, size = struct.unpack_from('<iI', b, fde+8)
    assert (fde+8+delta, size) == (lo, hi-lo)
    raw = b[lo-4096:hi-4096]
    print('FDE', hex(fde), hex(lo), hex(hi), hashlib.sha256(raw).hexdigest())
    code = {i.address: i for i in md.disasm(raw, lo)}
    assert sum(i.size for i in code.values()) == size
    for va, i in code.items():
        print(f'{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return code


lookup = decode(0xef9c74,0x4716880,0x471694d)


def window(fde, start, end, lo, hi):
    delta, length = struct.unpack_from('<iI', b, fde+8)
    assert (fde+8+delta, length) == (start,end-start)
    assert start <= lo < hi <= end
    print('FDE', hex(fde), hex(start), hex(end), 'excerpt')
    for i in md.disasm(b[lo-4096:hi-4096],lo):
        lookup[i.address] = i
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    assert i.address+i.size == hi


window(0xf87298,0x560eb10,0x560f890,0x560f185,0x560f1fd)
window(0xf87298,0x560eb10,0x560f890,0x560f4fa,0x560f500)
window(0xfc7310,0x5ab7f60,0x5ab80cb,0x5ab7fb3,0x5ab7fdc)
window(0xfc7310,0x5ab7f60,0x5ab80cb,0x5ab8054,0x5ab8069)
window(0xf7f058,0x543e100,0x543e5a4,0x543e111,0x543e17e)
window(0xf7f058,0x543e100,0x543e5a4,0x543e4a5,0x543e4c3)
window(0xf7f058,0x543e100,0x543e5a4,0x543e57f,0x543e594)


def check(code):
    for va, dest in [(0x560f1a5,0x4716880),(0x560f1f8,0x5ab7f60),
                     (0x47168ec,0x4717440),(0x4716910,0x3ee6c20),
                     (0x5ab7fb3,0x561dba0),(0x5ab8064,0x543e100)]:
        assert code[va].mnemonic == 'call' and code[va].operands[0].imm == dest
    assert code[0x560f1d1].disp-code[0x560f1ee].disp == code[0x5ab7fc8].disp == 8
    assert code[0x5ab805e].op_str == 'rdi, rsi'
    assert code[0x5ab8061].op_str == 'rsi, rax'
    for va in [0x543e114,0x543e126]:
        assert code[va].mnemonic == 'je' and code[va].operands[0].imm == 0x543e57f
    assert code[0x543e57f].op_str == 'rax, rsi'
    assert code[0x543e4bd].op_str == '0x543e150'
    assert code[0x4716923].operands[-1].imm == 56


check(lookup)
bad = lookup.copy()
bad[0x543e126] = next(md.disasm(bytes.fromhex('0f8553040000'),0x543e126))
try:
    check(bad)
except AssertionError:
    print('rejected inverted zero-length branch')
else:
    raise AssertionError

fields = [(lookup[a].disp, lookup[a].operands[1].size) for a in (0x47168a6,0x47168b6)]
loads = [(lookup[a].disp, lookup[a].operands[1].size) for a in (0x543e174,0x543e16c)]
step = 1 << lookup[0x543e163].operands[1].imm
assert lookup[0x47168cb].operands[1].imm == 65535


def extract(blob, base, parts):
    return b''.join(blob[base+x:base+x+n] for x,n in parts)


def expected(mode, count):
    row = bytearray([204]*56)
    struct.pack_into('<QQ',row,8,0x123456789abcdef0,count)
    row[32:52] = bytes([7])*20
    if 1 <= mode <= 20:
        row[31+mode] ^= 1
    if mode == 23:
        row[32] ^= 1
    # Two matching control lanes in the multi-row fixtures. First key
    # differs in its final byte. See control-probes for the full walk.
    rows = [] if mode == 0 else [row]
    if mode >= 22:
        other = row.copy()
        other[51] ^= 1
        rows.insert(0,other)
    selected = next((r for r in rows if extract(r,0,fields)==bytes([7])*20),None)
    n = struct.unpack_from('<Q',selected,lookup[0x543e11a].disp)[0] if selected else 0
    keys = [7]
    if n:
        assert struct.unpack_from('<Q',selected,lookup[0x543e12f].disp)[0] == 0x123456789abcdef0
        data = b''.join(bytes([170])*24+bytes([v])*20+bytes([170])*20 for v in [3,5,11])
        keys.extend(extract(data,i*step,loads)[0] for i in range(n))
    code = 0 if sum(keys)>=15 else lookup[0x560f4fa].operands[1].imm
    seen = int(''.join(f'{k:02}' for k in keys))
    return f'batch {mode} {count} {int(len(rows)>1)} {int(n>0)} {seen} {code}'


out = subprocess.check_output('cargo test -q --locked --offline --manifest-path src/node115-fees/Cargo.toml --test middle middle_gate -- --nocapture'.split(), text=True)
actual = [line for line in out.splitlines() if line.startswith('batch ')]
print(*actual,sep='\n')
assert actual == [expected(m,n) for n in range(4) for m in range(24)]
print('96/96 middle gate traces')
