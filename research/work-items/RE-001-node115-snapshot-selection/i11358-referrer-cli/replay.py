"""Offline #115 tag 12. Read the authenticated ELF only."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import capstone as cs

elf = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(elf).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301' or not __debug__:
    raise SystemExit('require #115 and enabled assertions')
print('RE-001 #11358', digest, 'capstone', cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ranges = {}
for f in (0x117c49c, 0x13673dc, 0x1298154, 0x11366b4, 0x10f6ee0,
          0x11a3a5c, 0x112c7f8, 0x1172d14, 0x102d9c8):
    _, cie, delta, size = unpack_from('<IIiI', elf, f)
    if not (f+4-cie in (0x103d604, 0xca6ed8)):
        raise AssertionError()
    start = f+8+delta
    ranges[start] = start+size
    print(f'FDE {f:x} {elf[f:f+16].hex()} {start:x}..{start+size:x}')

def span(a, b, selective=False):
    if not (any(lo <= a < b <= hi for lo, hi in ranges.items())):
        raise AssertionError()
    rows = list(md.disasm(elf[a-4096:b-4096], a))
    if not (rows[-1].address + rows[-1].size == b):
        raise AssertionError()
    for i in rows:
        if not selective or i.mnemonic.startswith('j') or any(
                md.reg_name(r) in ('rbp','ebp','bp','bpl','r14','r14d','r14w','r14b')
                for r in i.regs_access()[1]):
            print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return rows

def table(data, tag):
    return 0x60411c + unpack_from('<i', data, 4*(tag-2))[0]

def check(rows, base):
    writes = [i.address for i in rows if any(
        md.reg_name(r) in ('rbp','ebp','bp','bpl','r14','r14d','r14w','r14b')
        for r in i.regs_access()[1])]
    if not (writes == [0x2ae4233, 0x2ae4311]):
        raise AssertionError()
    if not (rows[0].op_str == 'rbp, 0x8000000000000000'):
        raise AssertionError()
    if not (next(i for i in rows if i.address == 0x2ae4311).op_str == 'r14, [rbp + 1]'):
        raise AssertionError()
    if not (table(base, 12) == 0x2ae5c15 and table(base, 13) == 0x2ae464d):
        raise AssertionError()

prefix = span(0x2ae4233, 0x2ae4586, True)
base = elf[0x60411c:0x604154]
check(prefix, base)
print('60411c', base.hex(), 'tags 12/13', hex(table(base,12)), hex(table(base,13)))
ins = {i.address:i for a,b in [
    (0x2ae4586,0x2ae45b7), (0x2ae5c15,0x2ae5cb5), (0x2ae5e02,0x2ae5e15),
    (0x564a680,0x564a6ca), (0x273bb10,0x273bb29),
    (0x273bb9d,0x273bbf7), (0x273bc5b,0x273bc89)] for i in span(a,b)}
for site,dest in [(0x564a68c,0x422e410),(0x2ae5c7a,0x273bb10),(0x2ae5c82,0x2a9ff60),
                  (0x273bbdd,0x231ef30),(0x273bbe8,0x2daff70),(0x273bc6d,0x26a4970)]:
    i = ins[site]
    if not (i.mnemonic == 'call' and i.operands[0].imm == dest and dest in ranges):
        raise AssertionError()
rel = {s:v for s,t,v in iter_unpack('<QQq',elf[0x6be8:0x6be8+0x163cc8]) if t == 8}
for site,dest in [(0x2ae5c55,0x564a680),(0x2ae5c94,0x635de30),(0x2ae5e04,0x635de30)]:
    i = ins[site]
    slot = site+i.size+i.disp
    if not (i.mnemonic == 'call' and rel[slot] == dest and dest in ranges):
        raise AssertionError()
    print(f'{site:x} RELATIVE {slot:x} -> {dest:x}')
for va,op in [(0x2ae5c5e,'mov qword ptr [rsp + 0xd0], r14'),(0x2ae5c77,'xor r8d, r8d'),
              (0x273bb27,'je 0x273bb9d'),(0x273bbb0,'jne 0x273bb45'),
              (0x273bbb7,'movups xmm0, xmmword ptr [rsi + 0x970]'),(0x273bbf5,'je 0x273bc5b')]:
    if not (ins[va].mnemonic+' '+ins[va].op_str == op):
        raise AssertionError()
bad = bytearray(base)
bad[40:44] = base[44:48]
mut = bytearray(elf[0x2ae4233-4096:0x2ae4586-4096])
mut[0x2ae4314-0x2ae4233] = 0
for name, rows, data in [('neighbor tag', prefix,bad),
                         ('selector +0',list(md.disasm(mut,0x2ae4233)),base)]:
    try:
        check(rows, data)
    except AssertionError:
        print('rejected',name)
    else:
        raise RuntimeError(name)
print('direct_calls=6/6 relocated_calls=3/3 corruptions_rejected=2/2')
