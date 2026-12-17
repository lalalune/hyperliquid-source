"""Check both member calls and reuse the target-derived paired price stream."""
from pathlib import Path
import runpy
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
with open('artifacts/node/115/hl-node', 'rb') as f:
    def ins(va):
        f.seek(va - 4096)
        return next(cs.disasm(f.read(15), va))

    for call in (0x3c4ab2c, 0x3c4ab46):
        assert ins(call).mnemonic == 'call'
        assert ins(call).operands[0].imm == 0x469f430
    assert ins(0x3c4ab35).operands[1].imm == 32
    assert ins(0x469f441).operands[1].mem.disp == 24
    assert ins(0x469f456).operands[-1].imm == 344
    check = ins(0x469f45d)
    assert check.operands[0].mem.disp == 96 and check.operands[1].imm == 1
    assert ins(0x469f463).operands[0].imm == 0x469f4d8
    assert ins(0x469f46b).operands[1].mem.disp == 88

runpy.run_path(str(Path(__file__).resolve().parent.parent / 'spot-paired-price/vectors.py'))
