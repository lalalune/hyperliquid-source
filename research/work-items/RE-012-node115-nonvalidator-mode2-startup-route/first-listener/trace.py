"""Static caller-to-loader and initial port selection checks for #115."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v


def trace():
    image = v.TARGET.read_bytes()
    assert hashlib.sha256(image).hexdigest() == v.DIGEST
    print(v.DIGEST, 'capstone', v.capstone.__version__)
    elf = v.Elf(image)
    _, fdes, _ = v.fde_extents(image)
    bounds = {f['start']: f['end'] for f in fdes}
    code = {}
    for start in (0x2ae41e0, 0x2aeaef0, 0x4ec71b0, 0x2a64130):
        end = bounds[start]
        print('FDE', hex(start), hex(end), 'file', hex(elf.off(start)),
              hashlib.sha256(elf.read(start, end-start)).hexdigest())
        code.update(v.decode(elf, start, end))

    def carry(skip=None):
        t = v.Carry()
        t.mem['S', 0x70] = 'chain'
        for lo, hi in [(0x2aeaf5e, 0x2aeaf96), (0x2aebb0a, 0x2aebdc7)]:
            t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
            t.ptrmem = {('SP', 0x10): ('ptr', 'S', 0)}
            for pc in sorted(a for a in code if lo <= a < hi and a != skip):
                t.step(code[pc])
        return t.reg.get('rdi'), sorted(hex(a) for (s,a) in t.mem if s == 'S')

    arg, slots = carry()
    print('chain slots', slots, 'loader rdi', arg)
    assert arg == ('bytes', {0: 'chain'})
    for pc in (0x2aeaf62, 0x2aebb96, 0x2aebbc5, 0x2aebc35, 0x2aebda2):
        assert carry(pc)[0] != arg
        print('omitting', hex(pc), 'breaks chain transfer')
    for pc in (0x2ae45cc, 0x2ae4604, 0x2ae460b, 0x2ae461d, 0x2ae4627,
               0x2aeaf5e, 0x2aeaf62, 0x2aeaf8e, 0x2aeaf90, 0x2aee9eb, 0x2aee9f9,
               0x2aeea03, 0x2aebb0e, 0x2aebb3f, 0x2aebb96, 0x2aebbaa, 0x2aebbc0,
               0x2aebbc5, 0x2aebc18, 0x2aebc35, 0x2aebda2, 0x2aebdc7, 0x2aebdcd,
               0x4ec71c1, 0x4ec71cd, 0x4ec71d4, 0x2aebddb, 0x2aebde4, 0x2aebdf3,
               0x2aebdfb, 0x2a6414c, 0x2a64153, 0x2a64168, 0x2a64179, 0x2a64180,
               0x2a64184, 0x2a6418b, 0x2a6418f):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    assert elf.table(0x60411c, 1) == [0x2ae45b7]
    assert 0x290 - code[0x2ae461d].operands[1].mem.disp == 0x70
    assert code[0x2aeaf90].mnemonic == 'je' and code[0x2aeaf90].operands[0].imm == 0x2aee9eb
    assert elf.read(0x605e45, 17) == b'unsupported chain'
    assert elf.slot(0x64e7418) == ('relative', 0x4ec71b0)
    assert code[0x4ec71d4].mnemonic == 'ja' and code[0x4ec71cd].operands[1].imm == 1
    assert code[0x2aebdfb].operands[0].imm == 0x2a64130
    state = code[0x2aebddb].operands
    base = code[0x2aebde4].operands[1].mem.disp
    assert state[0].size == 2 and state[1].imm == 0
    assert state[0].mem.disp - base == code[0x2a64168].operands[1].mem.disp == 0x194
    assert elf.table(0x603058, 1) == [0x2a64168]
    ports = elf.read(0x607018, 14)
    print('0x605e45', elf.read(0x605e45,17).hex(), '0x607018', ports.hex())
    assert int.from_bytes(ports[:2], 'little') == 4001


if __name__ == '__main__':
    trace()
