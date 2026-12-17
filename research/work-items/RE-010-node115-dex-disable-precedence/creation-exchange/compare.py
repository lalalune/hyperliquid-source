import hashlib, itertools, subprocess, sys, capstone as cs

print("capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
elf = open(sys.argv[1], 'rb')

def op(va):
    elf.seek(va - 0x1000)
    return next(md.disasm(elf.read(15), va)).operands

perps = op(0x2c46bb9)[1].mem.disp + op(0x4469e44)[0].mem.disp
assets = op(0x2c46c9a)[1].imm + op(0x4469fdb)[1].mem.disp
kind = op(0x2c46bdd)[1].mem.disp
assert op(0x2c46cbf)[0].mem.disp - op(0x2c46d1d)[1].mem.disp == op(0x4469e0a)[1].mem.disp
limit, full, unknown, mask, denied, mode, nonzero = [
    op(va)[1].imm for va in (0x4469e44, 0x4469e87, 0x4469ffc, 0x4469fe1,
                              0x4469fec, 0x4469ff6, 0x446a0bc)]
print(perps, assets, kind, limit, full, unknown, mask, denied, mode, nonzero)
rows = []
expected = []
for n, count, index, k, flag in itertools.product(
        [1, limit, limit+1, 2**63], [0, 1, 2, 2**64-1],
        [0, 1, 2**63, 2**64-1], range(4), [0, 1, 2, 255]):
    row = bytearray([0xad])*0x3ad8
    for pos, value in [(perps,n), (assets,count), (0,index)]:
        row[pos:pos+8] = value.to_bytes(8, 'little')
    row[8], row[kind] = flag, k
    rows.append(row)
    tag = full if n > limit else unknown if index >= count else 0
    if not tag and flag & mask:
        tag = mode if k == denied else nonzero if index else 0
    expected.append(tag.to_bytes(2, 'little'))
for name, pos in [('target', None), ('kind', kind), ('count_high', assets+7)]:
    data = bytearray().join(rows)
    if pos is not None:
        for j in range(pos, len(data), len(rows[0])):
            data[j] ^= 1
    raw = subprocess.check_output([sys.argv[2]], input=data)
    assert len(raw) == 2*len(rows)
    diff = sum(raw[2*i:2*i+2] != e for i,e in enumerate(expected))
    print(name, 'mismatches', diff, 'of', len(rows), hashlib.sha256(raw).hexdigest())
    assert (diff == 0) == (pos is None)
