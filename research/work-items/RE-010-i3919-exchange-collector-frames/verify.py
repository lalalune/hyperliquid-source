"""Compile and check the six default collector callees without counting aliases."""
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = ROOT / 'research/work-items/RE-010-i3919-exchange-map-cleanups'
sys.path.insert(0, str(PARENT))
import census as c
from fde_extents import eh_frame_records


def extract(name, sizes):
    parents = c.build(name, False)
    found = {}
    for path in sorted((c.WORK / name / 'release/deps').glob('exch.exch.*.rcgu.o')):
        with path.open('rb') as fp:
            elf = ELFFile(fp)
            for n in sizes:
                # Use the actual section associated with the call, including
                # the local symbol when several CGUs emitted the same code.
                parent_sec = '.text.' + parents[n][-1]
                for index in (1, 8, 6):
                    sym = parents[n][1][index][3]
                    secname = sym if sym.startswith('.text.') else '.text.' + sym
                    if sym.startswith('.text.') and not elf.get_section_by_name(parent_sec):
                        continue
                    sec = elf.get_section_by_name(secname)
                    if not sec:
                        continue
                    key = n, index
                    c.require(key not in found, 'duplicate section')
                    rel = elf.get_section_by_name('.rela' + secname)
                    symbols = elf.get_section(rel['sh_link'])
                    ops = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                            symbols.get_symbol(r['r_info_sym']).name) for r in rel.iter_relocations()]
                    refs = elf.get_section_by_name('.rela.eh_frame')
                    symbols = elf.get_section(refs['sh_link'])
                    ref, = [r for r in refs.iter_relocations()
                            if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == elf.get_section_index(secname)]
                    c.require(ref['r_info_type'] == 2 and ref['r_addend'] == 0, 'PC32 start')
                    off = ref['r_offset'] - 8
                    eh = elf.get_section_by_name('.eh_frame').data()
                    frame = read_frame(eh, off, sec.data_size)
                    cie_at = off + 4 - struct.unpack_from('<I', frame, 4)[0]
                    cie = read_cie(eh, cie_at)
                    found[key] = secname, sec.data(), ops, frame, cie
    c.require(len(found) == 6, f'missing callees {list(found)}')
    return found


def read_cie(data, off):
    length, identity = struct.unpack_from('<II', data, off)
    c.require(identity == 0 and data[off+8:off+12] == b'\x01zR\0', 'unexpected CIE')
    return data[off:off+length+4]


def located_frame(frame, at, cie_at, start):
    out = bytearray(frame)
    c.require(out[8:12] == bytes(4), 'unplaced PC32')
    struct.pack_into('<Ii', out, 4, at + 4 - cie_at, start - (at + 8))
    return bytes(out)


def read_frame(data, off, size):
    length, = struct.unpack_from('<I', data, off)
    raw = data[off:off+length+4]
    c.require(struct.unpack_from('<I', raw, 12)[0] == size and raw[16] == 0, 'frame range or LSDA')
    return raw


def slots(im):
    free, = (slot for slot, addr in im.relative().items() if addr == 0x635de30)
    syms = im.named['.dynsym']['offset']
    strings = im.named['.dynstr']['offset']
    def is_bcmp(idx):
        offset, = struct.unpack_from('<I', im.blob, syms + idx * 24)
        return im.blob[strings+offset:strings+offset+5] == b'bcmp\0'
    bcmp, = (slot for slot, kind, _, idx in im.relocations() if kind == 6 and is_bcmp(idx))
    return {'bcmp': bcmp, '_rjem_sdallocx': free}


def place(body, ops, start, got):
    placed = bytearray(body)
    for off, kind, addend, name in ops:
        c.require(kind == 9 and addend == -4 and placed[off:off+4] == bytes(4), 'GOTPCREL')
        struct.pack_into('<i', placed, off, got[name] + addend - start - off)
    return bytes(placed)


def main():
    im = c.load_image(expected=c.TARGET)
    got = slots(im)
    sizes = [spec[0] - start for start, spec in c.SPECS.items()]
    helpers = extract('default', sizes)
    c.require(helpers == extract('default-repeat', sizes), 'two builds differ')
    fdes = {row['start']: row for row in eh_frame_records(im.blob)[1]}
    collectors = c.build('a', True)
    text_start, text = im.text_bytes()
    print(c.TARGET, got)
    for start, (end, _, _, _, dests) in c.SPECS.items():
        # The default object reverses the last two landing pads.
        for index, parent_index in ((1, 1), (6, 8), (8, 6)):
            sym, body, ops, frame, cie = helpers[end-start, index]
            va = dests[parent_index]
            target = fdes[va]
            c.require(target['lsda'] is None and target['end'] == va + len(body), 'helper extent')
            actual = read_frame(im.blob, im.offset(target['fde']), len(body))
            cie_target = read_cie(im.blob, im.offset(target['cie']))
            print('CIE', hex(target['cie']), cie.hex(), cie_target.hex())
            c.require(cie == cie_target, 'CIE')
            at = target['fde']
            c.require(located_frame(frame, at, target['cie'], va) == actual, 'placed FDE')
            c.require(located_frame(frame, at, target['cie'] + 4, va) != actual, 'wrong CIE')
            c.require(located_frame(frame, at, target['cie'], va + 1) != actual, 'wrong start')
            c.require(ops == sorted(ops) and ops[0][0] > 0, 'empty or unordered prefix')
            placed = place(body, ops, va, got)
            pos = im.offset(va)
            linked = im.blob[pos:pos+len(body)]
            c.require(placed == linked, 'placed code')
            for a, b in ((placed, linked), (located_frame(frame, at, target['cie'], va), actual),
                         (cie, cie_target)):
                for i in range(len(a)):
                    altered = bytearray(a)
                    altered[i] ^= 1
                    c.require(altered != b, 'accepted mutation')
            for off, _, _, _ in ops:
                bad = bytearray(placed)
                bad[off] ^= 8
                c.require(bad != linked, 'accepted shifted operand')
            # Search the entire target text for all equally valid placements.
            prefix = body[:ops[0][0]]
            at = text.find(prefix)
            hits = []
            while at >= 0:
                candidate = text_start + at
                if text[at:at+len(body)] == place(body, ops, candidate, got):
                    hits.append(hex(candidate))
                at = text.find(prefix, at+1)
            # Only the direct E8 in the matched collector selects this instance.
            parent_ops = collectors[end-start][1]
            off, kind, addend, callee = parent_ops[parent_index]
            c.require(kind == 4 and addend == -4 and sym.removeprefix('.text.') ==
                      callee.removeprefix('.text.'), 'ExtTSP and default symbol disagree')
            site = start + off - 1
            c.direct(im, site, va)
            c.require(hex(va) in hits and len(hits) > 1, 'missing twin')
            other = next(int(x, 16) for x in hits if x != hex(va))
            try:
                c.direct(im, site, other)
            except ValueError:
                pass
            else:
                raise ValueError('accepted a different callee with the same placed code')
            print(hex(start), hex(site), hex(va), len(body), len(ops), 'placed FDE', len(actual),
                  'hits', len(hits), hits)
            print('body', body.hex())
            print('object', frame.hex(), 'target', hex(target['fde']), actual.hex())
            print(sym, ops, c.digest(body), c.digest(placed))


if __name__ == '__main__':
    main()
