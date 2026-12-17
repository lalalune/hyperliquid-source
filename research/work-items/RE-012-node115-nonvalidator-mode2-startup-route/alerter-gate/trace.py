"""Follow the decoded mode-2 setting branches. No node execution."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

image = v.TARGET.read_bytes()
assert hashlib.sha256(image).hexdigest() == v.DIGEST
print(v.DIGEST, 'capstone', v.capstone.__version__)
elf = v.Elf(image)
_, fdes, _ = v.fde_extents(image)
bounds = {f['start']: f['end'] for f in fdes}
code = {}
for start in (0x2aeaef0, 0x50dad90, 0x5a69e60, 0x5a69c10):
    end = bounds[start]
    print('FDE', hex(start), hex(end), 'file', hex(elf.off(start)),
          hashlib.sha256(elf.read(start, end-start)).hexdigest())
    code.update(v.decode(elf, start, end))
for lo, hi in [(0x2aebda2,0x2aebdb0),(0x2aebe6b,0x2aebe97),
               (0x50dadb4,0x50dadbf),(0x50db065,0x50db06d),
               (0x5a69e71,0x5a69e78),(0x5a69ea0,0x5a69f60),
               (0x5a69c24,0x5a69c61),(0x5a6a45d,0x5a6a484)]:
    for pc in sorted(a for a in code if lo <= a < hi):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
assert elf.slot(0x64e7420) == ('relative',0x5a69e60)
assert code[0x2aebe8a].bytes.hex() == 'ff1590b59f03'
assert code[0x5a69ee1].operands[0].imm == 0x50dad90
for a, data in [(0x435d62,b'\xc0//hyperliquid_data/spawn_visor_time_lock_alerter\0'),
                (0x93ad97,b'visor_time_lock'),(0x93ada6,b'publisher_visor_time_lock')]:
    assert elf.read(a,len(data)) == data
    print(hex(a),data.hex())

def matrix(invert=None):
    rows = []
    for chain in (1,2,3):
        for error, value in [(1,None),(0,2),(0,0),(0,1)]:
            regs = {'byte ptr [rsp + 0x18]':error, 'byte ptr [rsp + 0x14]':chain,
                    'byte ptr [rbx]':2, 'eax':value}
            pc = 0x5a69ee6
            for _ in range(24):
                if pc in (0x5a69f30,0x5a6a4eb):
                    rows.append(int(pc == 0x5a69f30))
                    break
                i = code[pc]
                pc += i.size
                if i.mnemonic == 'cmp':
                    equal = regs[i.op_str.split(',')[0]] == i.operands[1].imm
                elif i.mnemonic == 'test':
                    assert i.op_str == 'eax, eax'
                    equal = value == 0
                elif i.mnemonic in ('je','jne'):
                    if (equal == (i.mnemonic == 'je')) ^ (i.address == invert):
                        pc = i.operands[0].imm
                elif i.mnemonic == 'jmp':
                    pc = i.operands[0].imm
                else:
                    assert i.mnemonic in ('mov','movzx','call')
            else:
                raise AssertionError('no exit')
    return rows

print('chain 1/2/3: error absent false true',matrix())
assert matrix() == [0,0,0,1]*3
for pc in (0x5a69eeb,0x5a69f05,0x5a69f1a,0x5a69f23,0x5a69f2a):
    print('inverted',hex(pc),matrix(pc))
    assert matrix(pc) != matrix()
