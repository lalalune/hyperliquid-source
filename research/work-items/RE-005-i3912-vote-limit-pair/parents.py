"""Static check of the wire names and vote word selecting the paired setters."""
import runpy
import struct

import capstone

lib = runpy.run_path('research/work-items/RE-010-alt-action-serializers/rebuild.py')
from byte_progress import require, digest

image = lib['Image'](lib['NODE'].read_bytes())
require(digest(image.data) == lib['SHA'], 'node #115')
print('Linux x86-64 node #115', lib['SHA'])
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def block(a, n):
    for ins in decoder.disasm(image.at(a, n), a):
        print(hex(ins.address), ins.mnemonic, ins.op_str)


def arm(parent, lea, expected):
    table = image.operand(parent, lea+3-parent)
    case = table + struct.unpack('<i', image.at(table+4*(84-20), 4))[0]
    require(case == expected and parent < case < image.ends[parent], 'word 84')
    print('word 84', hex(parent), hex(table), hex(case))
    block(parent, lea+16-parent)


arm(0x53bf840, 0x53bf85a, 0x53c0ac0)
block(0x53c0ac0, 0xe0)
for lea, label in [(0x53c0ad4, b'VoteGlobalAction'), (0x53c0adb, b'qq'),
                   (0x53c0b3c, b'd'), (0x53c0b5f, b't'), (0x53c0b85, b'u')]:
    dest = image.operand(lea, 3)
    require(image.at(dest, len(label)) == label, 'name')
    print(hex(lea), hex(dest), label.decode())
for parent, case, success in [(0x538cd30, 0x538e24b, 0x5395950),
                              (0x5397b50, 0x539906b, 0x53a0770)]:
    arm(parent, parent+0x2f, case)
    block(case, 128)
    block(case+0x25bd, 19)
    block(case+0x38a3, 14)
    block(success, 56)
