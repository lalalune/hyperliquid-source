"""Static facts quoted in README: incoming RELATIVE slots, FDE extents, the self deref, entries callee extents and their value-fmt calls."""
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
    if info & 0xffffffff == 8 and addend in (0x2d49a20, 0x4d99510, 0x4d9aa20):
        print('RELATIVE slot', hex(at), '->', hex(addend))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.syntax = capstone.CS_OPT_SYNTAX_INTEL
for start in (0x2d49a20, 0x4d99510, 0x4d9aa20, 0x2e36800):
    ins = list(md.disasm(data[start - 4096:start - 4096 + 16], start))
    print('FDE', hex(start), ends[start] - start, 'bytes;', '; '.join(i.mnemonic + ' ' + i.op_str for i in ins[3:5]))
for start in (0x25f7da0, 0x50ed620, 0x50ed800):
    calls = [i.op_str for i in md.disasm(data[start - 4096:ends[start] - 4096], start) if i.mnemonic == 'call']
    print('entries callee', hex(start), ends[start] - start, 'bytes, calls', ' '.join(calls))
