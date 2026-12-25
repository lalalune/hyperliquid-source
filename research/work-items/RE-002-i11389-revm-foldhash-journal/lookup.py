'''Evidence for the README: the #115 state lookup 0x3ed7e80 hashes with foldhash, and who registers it.'''
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import census as C  # noqa: E402

image = C.Image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for i in list(md.disasm(image.read(0x3ED7E80, 0x3ED7EC0), 0x3ED7E80))[:14]:
    print(hex(i.address), i.mnemonic, i.op_str)
for w in C.load_registry(C.ROOT)['windows']:
    if w['target'] == 'node115' and w['start'] in (0x3ED7E80, 0x4323270):
        print('registered: %x..%x %s' % (w['start'], w['end'], w['id']))
