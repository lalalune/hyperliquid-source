"""Static basic-block projection of the ready caller. No native execution."""
import hashlib
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v
sys.path.insert(0, str(root/'research/work-items/RE-012-node115-local-status-round'))
from projection import path
from bole_rate115 import Machine, HEAP_BASE, RAX, RBX, RBP, R15, load_image

im = load_image()
elf = v.Elf(im.blob)
print(v.DIGEST, v.capstone.__version__)
_, fdes, _ = v.fde_extents(im.blob)
bounds = {f['start']: f['end'] for f in fdes}
code = {}
for start in (0x2af45f0, 0x2adce40, 0x2ad7140):
    end = bounds[start]
    print('FDE', hex(start), hex(end), 'file', hex(elf.off(start)),
          hashlib.sha256(elf.read(start, end-start)).hexdigest())
    code.update(v.decode(elf, start, end))

for lo, hi in [(0x2add160,0x2add17a),(0x2add8c4,0x2add8e6),
               (0x2af4797,0x2af47ea),(0x2af4882,0x2af48d5),
               (0x2af49a0,0x2af4a24),(0x2af4a60,0x2af4a7a),
               (0x2af4a8e,0x2af4aa0),(0x2af4b41,0x2af4c7e),
               (0x2af4c7e,0x2af4d0c),(0x2ad7173,0x2ad71cf),
               (0x2af523a,0x2af5278),(0x2af536c,0x2af5398),
               (0x2af5d9e,0x2af5dbe)]:
    for pc in sorted(a for a in code if lo <= a < hi):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

labels = []
for i, a in enumerate(elf.table(0x606f48,4)):
    n = int.from_bytes(elf.read(0x4588a0+i*8,8),'little')
    labels.append(elf.read(a,n).decode())
    print(i, hex(a), n, labels[-1])
assert labels == ['network upgrade','fresh','stale','missing']
assert elf.location(0x6448358) == 'node/src/nv_stream.rs:137:13'
assert elf.slot(0x64df508) == ('import','memcpy')
assert code[0x2af4d07].operands[0].imm == 0x2ad7140
assert code[0x2af4cd1].disp-code[0x2af4cf0].disp == code[0x2ad718c].disp == 0x38
assert elf.table(0x603ef0,1) == [0x2ad718c]
assert code[0x2af4b41].disp == code[0x2ad71ba].disp == 0x20
assert code[0x2af4b5a].disp == code[0x2ad71b6].disp == 0x18
assert code[0x2af49d6].disp + code[0x2af4b94].disp == code[0x2af5265].disp
assert code[0x2af4a8e].disp + code[0x2af4b94].disp == code[0x2af536c].disp

H = 1 << 63
def outcomes(patches):
    result = []
    for word in [H,H+1,0,1,4,H-1,H+3]:
        m = Machine(im, patches)
        m.regs[R15] = HEAP_BASE
        m.memory.write(HEAP_BASE,8,word)
        edge = path(m,0x2af49a0,0x2af49c9,0x2af4a16)
        result.append((labels[m.regs[RAX]] if m.regs[RAX] < 4 else "invalid",hex(edge)))
    for entry in (0x2af5265,0x2af536c):
        for chain in (2,3):
            m = Machine(im, patches)
            m.regs[RBP] = HEAP_BASE
            m.regs[R15] = 2
            m.memory.write(HEAP_BASE+code[entry].disp,1,chain)
            edge = path(m,entry,0x2af5391,0x2af5376,0x2af5da2)
            result.append(hex(edge))
    return result

baseline = outcomes({})
print('dispatch',baseline)
assert baseline == [('network upgrade','0x2af4a16'),('fresh','0x2af4a16')] + [
    ('stale','0x2af49c9')]*4 + [('missing','0x2af49c9'),
    '0x2af5391','0x2af5da2','0x2af5376','0x2af5da2']
for pc in (0x2af49bd,0x2af49c7,0x2af526a,0x2af5371):
    old = elf.read(pc,1)[0]
    changed = outcomes({pc:old^1})
    differences = [i for i,(a,b) in enumerate(zip(baseline,changed)) if a!=b]
    print('flip',hex(pc),hex(old),differences)
    assert differences
