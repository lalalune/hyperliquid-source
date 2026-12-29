"""Compare the rebuilt TCP write polls with node #115 0x5ab5be0 and 0x2b7a290 (static only).

Usage: python3 -B replay.py BODY_DIR BODY_DIR TIMED_DIR TIMED_DIR
Each directory is a CARGO_TARGET_DIR that built body/ or timed/ with link.sh as the
x86_64-unknown-linux-gnu linker, so the post-LTO objects sit in
x86_64-unknown-linux-gnu/release/deps/h-*.objs. Nothing is linked or run.
"""
import collections
import glob
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_lsda_call_site as lsda  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FUNCS = [
    dict(key='write-body', start=0x5ab5be0, size=4348,
         body='ddfa8fe39cb056654cfb49807c4c77424dce7be6e0eab7b97e050e74fadc8186',
         symbol=r'^_ZN4wire6Stream10write_body28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E$'),
    dict(key='write-timed', start=0x2b7a290, size=4755,
         body='2bf6ed624f7fb94712c9834aff1dabd860f718c380e11ab5812642eba3ce09cb',
         symbol=r'^_ZN4wire6Stream11write_timed28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E$'),
]
# x86-64 relocation types that occur in the two bodies.
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
KIND = {PC32: 'pc32', PLT32: 'plt32', GOTPCREL: 'gotpcrel', GOTTPOFF: 'gottpoff'}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


class Elf:
    """Minimal ELF64 little-endian reader: sections, symbols and RELA records."""

    def __init__(self, data):
        self.data = data
        shoff, = struct.unpack_from('<Q', data, 0x28)
        entsize, count, strndx = struct.unpack_from('<HHH', data, 0x3a)
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
        names = self.sections[strndx][4]
        self.names = [self.cstr(names + s[0]) for s in self.sections]

    def cstr(self, pos):
        return self.data[pos:self.data.index(b'\0', pos)].decode()

    def blob(self, index):
        s = self.sections[index]
        return self.data[s[4]:s[4] + s[5]]

    def index(self, name):
        found = [i for i, n in enumerate(self.names) if n == name]
        assert len(found) == 1, (name, found)
        return found[0]

    def symbols(self, table):
        s = self.sections[table]
        strings = self.sections[s[6]][4]
        out = []
        for pos in range(s[4], s[4] + s[5], 24):
            name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', self.data, pos)
            out.append((self.cstr(strings + name), info, shndx, value, size))
        return out

    def rela(self, index):
        return list(struct.iter_unpack('<QQq', self.blob(index)))


def target_image():
    data = NODE.read_bytes()
    assert sha(data) == SHA
    elf = Elf(data)
    text = elf.sections[elf.index('.text')]
    eh = elf.sections[elf.index('.eh_frame')]
    gx = elf.sections[elf.index('.gcc_except_table')]
    _, fdes = lsda.walk_eh_frame(elf.blob(elf.index('.eh_frame')), eh[3])
    starts = {f['entry']: f for f in fdes}
    dynsym = elf.symbols(elf.index('.dynsym'))
    slots = {}
    for name in ('.rela.dyn', '.rela.plt'):
        for offset, info, addend in elf.rela(elf.index(name)):
            kind, sym = info & 0xffffffff, info >> 32
            slots[offset] = dynsym[sym][0] if kind in (6, 7) else ('relative', addend)
    def section_of(va):
        found = [n for n, sec in zip(elf.names, elf.sections) if sec[3] and sec[3] <= va < sec[3] + sec[5]]
        return found[0] if found else '?'

    def read(va, size):
        sec = elf.sections[elf.index(section_of(va))]
        return data[sec[4] + va - sec[3]:sec[4] + va - sec[3] + size]
    return dict(elf=elf, text=text, section_of=section_of, read=read, gx=gx, gxblob=elf.blob(elf.index('.gcc_except_table')),
                starts=starts, slots=slots)


def target_body(image, f):
    text = image['text']
    off = text[4] + f['start'] - text[3]
    body = image['elf'].data[off:off + f['size']]
    assert sha(body) == f['body']
    fde = image['starts'][f['start']]
    assert fde['range'] == f['size']
    rows = lsda.decode_lsda(image['gxblob'], fde['lsda']['value'], image['gx'][3])['call_sites']
    return body, [[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']] for r in rows]


def rebuilt(directory, f):
    hits = []
    for path in sorted(glob.glob(str(Path(directory) / 'x86_64-unknown-linux-gnu/release/deps/h-*.objs/*.o'))):
        elf = Elf(Path(path).read_bytes())
        table = [i for i, s in enumerate(elf.sections) if s[1] == 2]
        if not table:
            continue
        syms = elf.symbols(table[0])
        for name, info, shndx, value, size in syms:
            if info & 0xf == 2 and re.match(f['symbol'], name) and size:
                hits.append((elf, syms, name, shndx, value, size))
    (elf, syms, name, shndx, value, size), = hits
    assert value == 0 and elf.names[shndx] == '.text.' + name
    body = elf.blob(shndx)[:size]
    relocs = []
    for i, s in enumerate(elf.sections):
        if s[1] == 4 and s[7] == shndx:
            for offset, info, addend in elf.rela(i):
                sym = syms[info >> 32]
                label = sym[0] or elf.names[sym[2]]
                relocs.append((offset, info & 0xffffffff, label, addend, sym[1] & 0xf))
    relocs.sort()
    gx = elf.blob(elf.index('.gcc_except_table.' + name))
    rows = lsda.decode_lsda(gx, 0, 0)['call_sites']
    return dict(name=name, body=body, relocs=relocs,
                rows=[[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']] for r in rows])


def relax_ie_to_le(code, field):
    """The linker's initial-exec to local-exec rewrite of `mov reg, [rip+x@GOTTPOFF]`."""
    prefix, op, modrm = code[field - 3:field]
    assert op == 0x8b and prefix in (0x48, 0x4c) and modrm & 0xc7 == 0x05, code[field - 3:field].hex()
    return bytes([0x49 if prefix == 0x4c else 0x48, 0xc7, 0xc0 | (modrm >> 3) & 7])


def place(f, image, tbody, rb):
    body = bytearray(rb['body'])
    raw_equal = sum(a == b for a, b in zip(tbody, body))
    mask, records, forward, back, relaxed = set(), [], {}, {}, 0
    for offset, kind, label, addend, symtype in rb['relocs']:
        assert kind in KIND and body[offset:offset + 4] == bytes(4), (hex(offset), kind)
        if kind == GOTTPOFF:
            body[offset - 3:offset] = relax_ie_to_le(body, offset)
            mask.update(range(offset - 3, offset))
            relaxed += 1
        field = struct.unpack_from('<i', tbody, offset)[0]
        body[offset:offset + 4] = tbody[offset:offset + 4]
        mask.update(range(offset, offset + 4))
        pc = f['start'] + offset
        referent = field if kind == GOTTPOFF else pc + field - addend
        key = (KIND[kind], label)
        assert forward.setdefault(key, referent) == referent, (key, hex(referent))
        assert back.setdefault((KIND[kind], referent), key) == key, (hex(referent), key)
        record = dict(offset=offset, kind=KIND[kind], symbol=label, addend=addend,
                      target=('tpoff %d' % field) if kind == GOTTPOFF else hex(referent))
        if kind == GOTPCREL:
            slot = image['slots'][referent]
            record['slot'] = slot if isinstance(slot, str) else hex(slot[1])
            if isinstance(slot, str):
                assert slot == label, (slot, label)
        elif kind in (PC32, PLT32):
            section = image['section_of'](referent)
            record['section'] = section
            if referent in image['starts']:
                record['callee'] = 'fde'
            elif section.startswith('.plt'):
                stub = image['read'](referent, 6)
                assert stub[:2] == b'\xff\x25', hex(referent)
                slot = image['slots'][referent + 6 + struct.unpack_from('<i', stub, 2)[0]]
                assert slot == label, (slot, label)
                record['callee'] = 'plt ' + slot
            else:
                assert symtype != 2 and section != '.text', (label, hex(referent))
        records.append(record)
    outside = [i for i in range(len(tbody)) if i not in mask and tbody[i] != rb['body'][i]]
    assert not outside, outside[:8]
    assert bytes(body) == tbody
    for i in sorted(mask):
        bad = bytearray(body)
        bad[i] ^= 1
        assert bytes(bad) != tbody
    return bytes(body), records, dict(raw_equal=raw_equal, fields=len(records), relaxed_tls=relaxed,
                                      referents=len(forward), masked_bytes=len(mask))


def main(dirs):
    assert len(dirs) == 4
    image = target_image()
    print('RE-012 tcp write polls', SHA, sys.version.split()[0])
    results, all_records = {}, {}
    for f, pair in zip(FUNCS, (dirs[:2], dirs[2:])):
        tbody, trows = target_body(image, f)
        builds = [rebuilt(d, f) for d in pair]
        first = builds[0]
        for b in builds[1:]:
            assert (b['body'], b['relocs'], b['rows']) == (first['body'], first['relocs'], first['rows'])
        assert len(first['body']) == f['size']
        assert first['rows'] == trows
        placed, records, stats = place(f, image, tbody, first)
        named = sorted({r['callee'] for r in records if r.get('callee', '').startswith('plt')} |
                       {'got ' + r['slot'] for r in records if 'slot' in r and not r['slot'].startswith('0x')})
        print('%s %#x size %d/%d call-sites %d/%d equal; raw-equal %d; %d relocation fields '
              '(%d TLS relaxed), %d referents bound one-to-one; placed body %s' % (
                  f['key'], f['start'], len(first['body']), f['size'], len(first['rows']), len(trows),
                  stats['raw_equal'], stats['fields'], stats['relaxed_tls'], stats['referents'], sha(placed)))
        print('  builds %s' % ' '.join(pair))
        print('  rebuilt symbol %s raw %s' % (first['name'], sha(first['body'])))
        print('  named by target dynamic symbols: %s' % ', '.join(named))
        print('  calls or jumps to target FDE starts: %d; data referents by section: %s' % (
            sum(r.get('callee') == 'fde' for r in records),
            ', '.join('%s %d' % (k, v) for k, v in sorted(collections.Counter(
                r['section'] for r in records if 'section' in r and 'callee' not in r).items()))))
        (HERE / (f['key'] + '.placed.hex')).write_text(placed.hex() + '\n', encoding="utf-8")
        (HERE / (f['key'] + '.rebuilt.hex')).write_text(first['body'].hex() + '\n', encoding="utf-8")
        all_records[f['key']] = dict(start=hex(f['start']), size=f['size'], target_body_sha256=f['body'],
                                     rebuilt_symbol=first['name'], rebuilt_sha256=sha(first['body']),
                                     placed_sha256=sha(placed), call_site_rows=trows, fields=records)
        results[f['key']] = dict(stats, size=f['size'], call_sites=len(trows), builds=len(pair),
                                 placed_sha256=sha(placed), rebuilt_sha256=sha(first['body']))
    (HERE / 'records.json').write_text(json.dumps(dict(target=SHA, functions=all_records), indent=1) + '\n', encoding="utf-8")
    (HERE / 'results.json').write_text(json.dumps(dict(target=SHA, functions=results), indent=1) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main(sys.argv[1:])
