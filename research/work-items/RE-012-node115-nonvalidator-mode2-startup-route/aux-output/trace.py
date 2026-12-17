"""RE-001 #3906. Track mode-2 reader bytes into the auxiliary setter."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

image = v.TARGET.read_bytes()
v.need(hashlib.sha256(image).hexdigest() == v.DIGEST, "wrong target")
elf = v.Elf(image)
code = v.decode(elf, 0x2aeaef0, 0x2af0654)
print(v.DIGEST, 'Capstone', v.capstone.__version__)
calls = {0x2aebdfb: 0x2a64130, 0x2aebe8a: 0x5a69e60,
         0x2aec025: 0x51cf360, 0x2aec151: 0x2af0660}
for pc in sorted(set(calls) | {
        0x2aeb5d8, 0x2aeb5dc, 0x2aebb5c, 0x2aebb63, 0x2aebb6b,
        0x2aebe02, 0x2aebe0a, 0x2aebf76, 0x2aebfc9, 0x2aebfd1,
        0x2aec013, 0x2aec01a, 0x2aec022, 0x2aec032, 0x2aec039,
        0x2aec04a, 0x2aec0cf, 0x2aec0d1, 0x2aec0db, 0x2aec0e2}):
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    if pc in calls:
        via, dest = v.call_target(elf, i)
        print(via, '->', hex(dest))
        v.need(dest == calls[pc], 'wrong call')


def transfer(insns):
    t = v.Carry()
    t.mem = {('S', i): i for i in range(0x25)}
    t.mem['S', 0x72] = 'chain'
    t.ptrmem['SP', 0x10] = ('ptr', 'S', 0)
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    # Entry copy, mode-2 jump, successful setup with ready listener.
    for lo, hi in [(0x2aeaf73, 0x2aeaf8e), (0x2aeb5ad, 0x2aeb5e2),
                   (0x2aebb0a, 0x2aec025)]:
        for pc in sorted(a for a in insns if lo <= a < hi):
            i = insns[pc]
            if pc == 0x2aebfc9:
                v.need(t.reg['rbp'] == ('bytes', {0: 'chain'}), 'wrong chain guard')
            t.step(i)
            if pc == 0x2aebb5c:
                v.need(i.mnemonic == 'mov' and i.operands[1].imm == 0, 'sampler enabled')
                t.store(i, t.addr(i, i.operands[0]), 1, ('bytes', {0: 'zero'}))
    v.need(t.reg['rdi'] == ('ptr', 'S', 0xb30), 'output pointer')
    v.need(t.reg['rsi'] == ('ptr', 'SP', 0x3e0), 'input pointer')
    tags = [t.mem.get(('SP', 0x3e0 + i)) for i in range(0x25)]
    v.need(tags == [*range(24), 'zero', *range(24, 36)], f'wrong carry {tags}')
    return tags


print('setter +0..+0x24 from reader (decimal)', transfer(code))
for pc, index, value in [(0x2aebb5c, -1, 1), (0x2aebb63, 4, 0xaa),
                         (0x2aebb6b, 4, 0xb2), (0x2aebf76, 3, 0x20),
                         (0x2aec013, 3, 0x38),
                         (0x2aec01a, 4, 0xe8)]:
    raw = bytearray(code[pc].bytes)
    raw[index] = value
    changed, = v.MD.disasm(bytes(raw), pc)
    try:
        transfer({**code, pc: changed})
    except v.Fail as exc:
        print('rejected', hex(pc), raw.hex(), exc)
    else:
        raise AssertionError(hex(pc))
