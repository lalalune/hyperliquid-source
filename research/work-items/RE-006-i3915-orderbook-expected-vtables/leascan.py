"""Rip-relative lea references in #115 .text to the extra vtables of vtables.py (EXTRA). Static scan only."""
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from vtables import EXTRA  # noqa: E402


def main():
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        text = ELFFile(f).get_section_by_name('.text')
        f.seek(text['sh_offset'])
        body = f.read(text['sh_size'])
    base = text['sh_addr']
    want = {va for va, _, _ in EXTRA}
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', body):
        i = m.start()
        dest = base + i + 7 + struct.unpack('<i', body[i + 3:i + 7])[0]
        if dest in want:
            print('lea at %#x -> vtable %#x' % (base + i, dest))


if __name__ == '__main__':
    main()
