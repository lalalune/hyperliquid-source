"""Join spotSend's out-of-line time field writer to the scalar encoder."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'usd-send-withdraw'))
from replay import elf, run

body = 0x2413110
helper = 0x2459630
end = elf.extents[helper]
print('time FDE', hex(helper), hex(end), elf.digest(elf.binary[helper-4096:end-4096]))
ins = elf.code(helper, end)
for i in ins:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())
assert [i.operands[0].imm for i in ins if i.mnemonic == 'call'] == [0x25e8bf0, 0x25e9f10]
args = elf.code(0x24133a0, 0x24133bb)
assert args[0].op_str == 'r8, qword ptr [r15 + 0x68]'
assert args[-1].mnemonic == 'call' and args[-1].operands[0].imm == helper
key = args[1].address + args[1].size + args[1].operands[1].mem.disp
size = args[3].operands[1].imm
assert elf.binary[key:key+size] == b'time'
run(body, 3, [(29, b'spotSend')])
