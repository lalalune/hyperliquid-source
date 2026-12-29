"""RE-012 #11361, offline spot total comparison. Run from repository root."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from, pack
import difflib
import mmap
import subprocess
import tempfile
import capstone

packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
source = "src/hl-node/src/spot_state.rs"
before = Path(source).read_text(encoding="utf-8")
old = 'let unit: f64 = format!("1e{}", token.wei_decimals).parse().expect("a power of ten");'
new = 'let unit: f64 = (0..token.wei_decimals).fold(1.0, |v, _| v * 10.0);'
probe = (packet / "spot.rs").read_text(encoding="utf-8")
assert before.count(old) == 1 and old in ''.join(line.strip() for line in probe.splitlines())
assert new in probe and 'decimal(balance.total as f64 / unit)' in before
assert 'format!("{value:.10}")' in before
patch = difflib.unified_diff(before.splitlines(True), before.replace(old, new).splitlines(True),
                             'a/' + source, 'b/' + source, n=2)
assert ''.join(patch) == (packet / "spot.patch").read_text(encoding="utf-8")
print("RE-012 #11361 node115", digest)
print("source", sha256(before.encode()).hexdigest())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha256(elf).hexdigest() == digest


def read(fmt, pos):
    return unpack_from('<' + fmt, elf, pos)


def body(start, end):
    # .eh_frame_hdr has data-relative signed 32-bit pairs. Check the
    # referenced .eh_frame record's own PC-relative start and range.
    hdr = 0xb9ea40
    assert elf[hdr:hdr+4] == bytes.fromhex('011b033b')
    pos = elf.find(pack('<i', start-hdr), hdr+12, 0xca6ed8)
    assert pos >= hdr+12 and (pos-hdr-12) % 8 == 0
    p = hdr + read('i', pos+4)[0]
    rel, size = read('iI', p+8)
    assert (p+8+rel, size) == (start, end-start)
    data = elf[start-4096:end-4096]
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == size
    print(f"FDE {p:#x} [{start:#x},{end:#x}) sha256", sha256(data).hexdigest())
    return code


def rip(i):
    return i.address + i.size + i.disp


def show(i):
    print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


for start, end, calls in [
    (0x2a3af70, 0x2a3b69e, {0x2a3b0d0: 0x296a390, 0x2a3b22a: 0x296a390}),
    (0x296a390, 0x296cf96, {0x296a4c6: 0x2cfb930}),
    (0x2cfb930, 0x2cfba88, {0x2cfb96e: 0x2384360}),
]:
    code = body(start, end)
    for site, dest in calls.items():
        show(code[site])
        assert code[site].mnemonic == 'call' and code[site].operands[0].imm == dest
rows = body(0x2384360, 0x23848ac)
for site in (0x23843e6, 0x2384739):
    show(rows[site])
    assert rows[site].mnemonic == 'call' and rip(rows[site]) == 0x64e50a0
assert read('QQQ', 0x145830) == (0x64e50a0, 8, 0x2f0e5a0)
print("RELA 0x145830", elf[0x145830:0x145848].hex())
row = body(0x2f0e5a0, 0x2f0e76d)
for a, i in row.items():
    if a <= 0x2f0e5be or 0x2f0e64d <= a <= 0x2f0e6fb:
        show(i)
assert row[0x2f0e669].mnemonic == 'movzx' and row[0x2f0e669].disp == 0x49
assert row[0x2f0e6e9].operands[1].mem.scale == 8
assert row[0x2f0e6f2].mnemonic == 'divpd' and row[0x2f0e6f6].disp == 0x68
table = rip(row[0x2f0e6ae])
assert table == 0x7cab68
writer = body(0x2f0e8c0, 0x2f0eb2b)
for site, offset, key in [(0x2f0e974, 0x68, b'total'), (0x2f0e99b, 0x70, b'hold')]:
    for a, i in writer.items():
        if site <= a <= site+19:
            show(i)
    loc = rip(writer[site+4])
    assert writer[site].disp == offset and elf[loc:loc+len(key)] == key
    assert writer[site+14].operands[1].imm == len(key)
    assert writer[site+19].operands[0].imm == 0x2ebfd30
    print(hex(loc), key.decode())

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'spot'
    subprocess.run(['rustc', '+1.95.0', '-O', packet / 'spot.rs', '-o', exe], check=True)
    raw = subprocess.check_output([exe])
print("rust stdout sha256", sha256(raw).hexdigest())
lines = raw.decode().splitlines()
assert len(lines) == 512
amounts = [0, 1, 499999999999999, 500000000000000, 500000000000001,
           5000000000000000, 150000000000000000, 2**64-1]


def bits(x):
    return pack('>d', x).hex()


def expected(n, unit):
    x = float(n) / unit
    s = format(x, '.10f').rstrip('0')
    return bits(x) + '=' + s + ('0' if s.endswith('.') else '')


units = read('256d', table)
print("table sha256", sha256(elf[table:table+2048]).hexdigest())
for k, name in enumerate(['baseline', 'corrected']):
    bad, numeric, strings = [], 0, 0
    for d, unit in enumerate(units):
        scale, *values = lines[2*d+k].split()
        if scale != bits(unit):
            bad.append(d)
        assert len(values) == len(amounts)
        for n, got in zip(amounts, values):
            want = expected(n, unit)
            numeric += got[:16] != want[:16]
            changed = got[17:] != want[17:]
            strings += changed
            if changed or (d == 25 and abs(n-500000000000000) <= 1):
                print(name, d, n, "scale", scale, "actual", got, "expected", want)
    print(name, "unit mismatches /256", len(bad), "numeric /2048", numeric,
          "formatted /2048", strings)
    if k == 0:
        assert bad[0] == 25 and strings > 0
    else:
        assert not bad and not numeric and not strings
n = amounts[3]
for label, wrong in [('one-bit table fault', read('Q', table+25*8)[0] ^ 1),
                     ('adjacent index', read('Q', table+24*8)[0])]:
    result = expected(n, unpack_from('<d', pack('<Q', wrong))[0])
    assert result[17:] != expected(n, units[25])[17:]
    print("rejected", label, result)
