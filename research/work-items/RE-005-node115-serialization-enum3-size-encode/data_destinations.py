#!/usr/bin/env python3
"""Resolve the two data relocation destinations of #115 0x2e374e0 from the captured ELF (parsed, never executed).

+182 PC32 -> 0x6440bd8: read it as a core::panic::Location {file: &str, line: u32, col: u32} and print the file text.
+188 GOTPCREL -> 0x64df520: print its .rela.dyn row and the registered node115 window that covers its destination.
Standard library only. MIT.
"""
import glob, json, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


LOCATION, GOT = 0x6440bd8, 0x64df520

def dyn_relocs(d, wanted):
    """Return {slot: (type, symbol name or '', addend)} for .rela.dyn rows at the wanted addresses."""
    secs = {s['name']: s for s in sections(d)}
    sym, strs, rela = secs['.dynsym'], secs['.dynstr'], secs['.rela.dyn']
    out = {}
    for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
        off, info, add = struct.unpack_from('<QQq', d, pos)
        if off in wanted:
            name = ''
            if info >> 32:
                n = struct.unpack_from('<I', d, sym['offset'] + 24 * (info >> 32))[0]
                s0 = strs['offset'] + n
                name = d[s0:d.index(b'\0', s0)].decode()
            out[off] = (info & 0xffffffff, name, add)
    return out


def at(d, va, n):
    s = next(s for s in sections(d) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
    o = s['offset'] + va - s['address']
    return d[o:o + n]


def registered(addr):
    for p in ['research/byte-windows.json'] + sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.load(open(ROOT / p), object_pairs_hook=_strict_object_pairs_265_0004).get('windows', []):
            if w.get('target') == 'node115' and w['start'] <= addr < w['end']:
                yield w


def main():
    d = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    rel = dyn_relocs(d, {LOCATION, GOT})
    _, length, line, col = struct.unpack('<QQII', at(d, LOCATION, 24))
    ptr = rel[LOCATION][2]
    print(f'Location 0x{LOCATION:x}: RELATIVE file ptr 0x{ptr:x} len {length} -> {at(d, ptr, length).decode()}:{line}:{col}')
    dest = rel[GOT][2]
    print(f'GOT 0x{GOT:x}: RELATIVE -> 0x{dest:x}')
    for w in registered(dest):
        print(f'  covered by {w["id"]} ({w["label"]}), dependency={w.get("dependency")}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
