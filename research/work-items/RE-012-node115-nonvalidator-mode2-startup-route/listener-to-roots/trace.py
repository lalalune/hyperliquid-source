"""Extend the mode-2 tag trace to the chain, policy and absent vector."""
import hashlib
from pathlib import Path
import runpy
import sys

route = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(route))
import verify as v

roots = runpy.run_path(str(route.parent / 'RE-012-node115-gossip-startup-roots/verify.py'))
im = roots['load_image']()
proof = roots['target'](im)
print(v.DIGEST, 'root selector cases', proof['cases'])
elf = v.Elf(im.blob)
code = {}
for start in (0x2aeaef0, 0x2af0660, 0x2af45f0, 0x5644fd0):
    _, end = im.exact_fde(start)
    print('FDE', hex(start), hex(end), 'offset', hex(im.offset(start)),
          hashlib.sha256(elf.read(start,end-start)).hexdigest())
    code.update(v.decode(elf, start, end))


def transfer(skip=None):
    t = v.Carry()
    t.mem['S', 0x72] = 'chain'
    t.ptrmem = {('SP', 0x10): ('ptr', 'S', 0)}
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    for a in sorted(a for a in code if 0x2aebb0a <= a < 0x2aec151 and a != skip):
        t.step(code[a])
        if a == 0x2aebdc7:
            t.reg['rax'] = ('ptr', 'policy', 0)
    assert t.reg['rsi'] == ('ptr', 'S', 0x1728)
    return t.mem.get(('S',0x1748)), t.ptrmem.get(('S',0x1740))


expected = ('chain', ('ptr', 'policy', 0))
print('startup +20 and +18', transfer())
assert transfer() == expected
for pc in (0x2aebdcd,0x2aebedb,0x2aebf33,0x2aebf76,0x2aec125,0x2aec12c):
    observed = transfer(pc)
    assert observed != expected
    print('omitted', hex(pc), observed)
for lo, hi in [(0x2aebdfb,0x2aebe31), (0x2aeca04,0x2aeca19), (0x2af023a,0x2af0244),
               (0x2aebedb,0x2aebeed), (0x2aebf33,0x2aebf51), (0x2aebf76,0x2aebf7d),
               (0x2aec116,0x2aec156), (0x2af06bb,0x2af0734), (0x2af4604,0x2af46c8),
               (0x5644fe1,0x5645002)]:
    for a in sorted(a for a in code if lo <= a < hi):
        i = code[a]
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
assert code[0x2aebe02].operands[1].imm == 2
assert code[0x2aebe0a].mnemonic == 'je' and code[0x2aebe0a].operands[0].imm == 0x2aeca04
assert code[0x2aeca12].operands[1].imm == 4
assert elf.table(0x604308,1) == [0x2af4621]
mask = elf.read(0x4559b0,4)
bits = elf.read(0x454a60,4)
print('mask and bits', mask.hex(), bits.hex())
assert mask[1] == 255 and bits[1] == 0
assert code[0x2af0710].operands[0].mem.disp - 0x28 == 0x1101
assert code[0x2af4658].operands[0].mem.disp + 1 == code[0x2af467e].operands[1].mem.disp
assert code[0x2af06f3].operands[1].imm % (1<<64) == 1<<63
assert code[0x2af06fd].operands[0].mem.disp == 0x28
assert elf.slot(0x64e74d0) == ('relative',0x5644fd0)
print('chain table', proof['chain_table'])
for a, n in [(0x5645b34,11), (0x5645b5b,18)]:
    print(hex(a), elf.read(a,n).hex())
