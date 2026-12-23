"""List JSON bracket and comma byte stores in #115 0x47744e0 and its callees, with direct callers."""
from pathlib import Path
import struct

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
CHARS = {0x5b: '[', 0x5d: ']', 0x7b: '{', 0x7d: '}', 0x2c: ','}


def main():
    with open(ROOT / 'artifacts/node/115/hl-node', 'rb') as f:
        text = ELFFile(f).get_section_by_name('.text')
        base = text['sh_addr']
        f.seek(text['sh_offset'])
        blob = f.read(text['sh_size'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, size in [(0x47744e0, 791), (0x4776230, 2988), (0x4771750, 326)]:
        code = blob[start - base:start - base + size]
        stores = []
        for ins in md.disasm(code, start):
            if ins.mnemonic == 'mov' and ins.op_str.startswith('byte ptr ['):
                imm = ins.op_str.rsplit(', ', 1)[-1]
                if imm.startswith('0x') and int(imm, 16) in CHARS:
                    stores.append('%#x:%s' % (ins.address, CHARS[int(imm, 16)]))
        callers = [hex(base + i) for i in range(len(blob) - 4) if blob[i] == 0xe8
                   and base + i + 5 + struct.unpack_from('<i', blob, i + 1)[0] == start]
        print(hex(start), size, 'B | stores', ' '.join(stores) or '-', '| direct callers', ' '.join(callers))


if __name__ == '__main__':
    main()
