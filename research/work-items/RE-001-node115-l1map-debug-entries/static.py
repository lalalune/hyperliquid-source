"""Static facts quoted in README: incoming RELATIVE slots, entries callee extents, operands inside 0x50ed440."""
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
ends = dict((r['start'], r['end']) for r in eh_frame_records(data)[1])
rela = next(s for s in sections(data) if s['name'] == '.rela.dyn')
for at, info, addend in struct.iter_unpack('<QQq', data[rela['offset']:rela['offset'] + rela['size']]):
    if info & 0xffffffff == 8 and addend in (0x4e03d60, 0x2e36800):
        print('RELATIVE slot', hex(at), '->', hex(addend))
for start in (0x4e03d60, 0x2e36800, 0x50ed440, 0x25f7f80):
    print('FDE', hex(start), ends[start] - start, 'bytes')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.syntax = capstone.CS_OPT_SYNTAX_INTEL
for ins in md.disasm(data[0x50ed440 - 4096:ends[0x50ed440] - 4096], 0x50ed440):
    if ins.mnemonic in ('call', 'lea', 'mov') and ('rip' in ins.op_str or ins.mnemonic == 'call'):
        print(hex(ins.address), ins.mnemonic, ins.op_str)
