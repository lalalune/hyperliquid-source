"""RE-001 #3906: Deserialize for Time (chrono 0.4.38 NaiveDateTime newtype) from a serde_json object key (0x269ee40).

  census.py --build DIR   read the probe that build.sh linked into DIR, compare it with node #115, require the committed files
  census.py --write DIR   the same, but write bodies.bin and census.json
  census.py --recorded    no compiler: recheck bodies.bin and census.json against node #115, with negative controls

Static only: the captured node is read, never run.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  
from fde_extents import fde_extents  

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-i3906-time-key-json-'
TARGETS = [
    dict(start=0x269ee40, end=0x269f007, symbol=("5probe", "for$u20$probe..Time$GT$", "11deserialize"),
         label='Deserialize for Time (newtype of chrono 0.4.38 NaiveDateTime, FromStr inlined) from a serde_json 1.0.152 '
               'StrRead object key (0x269ee40)'),
]
PCREL = (2, 4, 9, 41, 42)
ITEMS = (0x6405668, 0x6405818)  # node #115 begin and end of NaiveDateTime::from_str ITEMS
ITEM_BYTES = 24


def need(ok, why):
    if not ok:
        raise SystemExit('FAILED: ' + why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.elf = ELFFile(open(path, 'rb'))

    def read(self, va, n):
        for s in self.elf.iter_segments():
            if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va + n <= s['p_vaddr'] + s['p_filesz']:
                o = s['p_offset'] + va - s['p_vaddr']
                return self.data[o:o + n]
        return None

    def got(self, va):
        for sec in self.elf.iter_sections():
            if sec['sh_type'] != 'SHT_RELA' or not sec.name.startswith('.rela.dyn') and sec.name != '.rela.plt':
                continue
            syms = self.elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                if r['r_offset'] == va:
                    if r['r_info_sym']:
                        return syms.get_symbol(r['r_info_sym']).name
                    return r['r_addend']
        return struct.unpack('<Q', self.read(va, 8))[0]

    def relative(self, va):
        '''Addend of an R_X86_64_RELATIVE dynamic relocation at va, or None.'''
        if not hasattr(self, '_rel'):
            self._rel = {}
            for sec in self.elf.iter_sections():
                if sec['sh_type'] == 'SHT_RELA' and sec.name.startswith('.rela.dyn'):
                    for x in sec.iter_relocations():
                        if x['r_info_type'] == 8:
                            self._rel[x['r_offset']] = x['r_addend']
        return self._rel.get(va)


def item_table(img, va, n):
    '''chrono format::Item records at va: raw words, with each relocated &str replaced by its text.'''
    out = []
    for k in range(0, n * ITEM_BYTES, 8):
        ptr = img.relative(va + k)
        if ptr is not None:
            length = struct.unpack('<Q', img.read(va + k + 8, 8))[0]
            out.append(('str', img.read(ptr, length)))
        else:
            out.append(('word', img.read(va + k, 8)))
    return out


def node_image():
    img = Image(ROOT / 'artifacts/node/115/hl-node')
    need(sha(img.data) == SHA, 'target digest')
    return img


def node_fde(img):
    return {r['start']: r['end'] for r in fde_extents(img.data)[1]}


def dest(body, offset, base):
    return base + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def string_length(body, offset):
    for k in range(offset + 4, len(body) - 5):
        if body[k] in (0xba, 0xbe):
            return struct.unpack_from('<I', body, k + 1)[0]
    return None


def fields(src, va, size):
    rela = src.elf.get_section_by_name('.rela.text')
    need(rela is not None, 'probe was linked without --emit-relocs')
    syms = src.elf.get_section(rela['sh_link'])
    rows = []
    for r in rela.iter_relocations():
        if va <= r['r_offset'] < va + size:
            y = syms.get_symbol(r['r_info_sym'])
            name = y.name or src.elf.get_section(y['st_shndx']).name
            rows.append({'offset': r['r_offset'] - va, 'kind': r['r_info_type'], 'width': 4,
                         'addend': r['r_addend'], 'symbol': name})
    return sorted(rows, key=lambda r: r['offset'])


def jump_table(img, table, start, end, n=16):
    rel = []
    for k in range(n):
        raw = img.read(table + 4 * k, 4)
        if raw is None or len(raw) != 4:
            raise ValueError('unreadable jump table entry')
        t = table + struct.unpack('<i', raw)[0]
        if not start <= t < end:
            raise ValueError('jump table target out of range')
        rel.append(t - start)
    return rel


def check_fields(node, fde, t_start, rows, body, target, src=None, src_va=None):
    t_end = t_start + len(target)
    out = []
    for r in rows:
        need(r['kind'] in PCREL, 'field kind %d' % r['kind'])
        t = dest(target, r['offset'], t_start)
        row = dict(r, target=hex(t))
        if r['kind'] == 4:
            need(t in fde, '%#x: call into the middle of a function' % t)
            row['check'] = 'call to a complete #115 function, %d bytes' % (fde[t] - t)
        elif r['kind'] in (9, 41, 42):
            slot = node.got(t)
            row['got'] = hex(t)
            if isinstance(slot, str):
                need(slot.split('@')[0] == r['symbol'], 'import %s for %s' % (slot, r['symbol']))
                row['check'] = 'same import'
            else:
                need(slot in fde, 'GOT slot %#x' % t)
                row['target'] = hex(slot)
                row['check'] = 'GOT to a complete #115 function, %d bytes' % (fde[slot] - slot)
        elif t in ITEMS:
            n = (ITEMS[1] - ITEMS[0]) // ITEM_BYTES
            if src is not None:
                s = dest(body, r['offset'], src_va)
                other = [dest(body, x['offset'], src_va) for x in rows if dest(target, x['offset'], t_start) in ITEMS]
                need(max(other) - min(other) == ITEMS[1] - ITEMS[0], 'Item slice length')
                base = min(other)
                need(item_table(src, base, n) == item_table(node, ITEMS[0], n), 'chrono Item table differs')
            row['check'] = 'data: %s of the static [chrono::format::Item; %d] of NaiveDateTime::from_str, same records and texts' % (
                'start' if t == ITEMS[0] else 'end', n)
        else:
            table = jump_table(node, t, t_start, t_end)
            n = string_length(target, r['offset'])
            text = node.read(t, n) if n else None
            if len(table) >= 2:
                if src is not None:
                    s = dest(body, r['offset'], src_va)
                    need(jump_table(src, s, src_va, src_va + len(body), len(table)) == table, 'jump table differs')
                row['check'] = 'data: jump table of %d entries, same function offsets %s' % (len(table), table)
            elif text and all(0x20 <= c < 0x7f for c in text):
                if src is not None:
                    need(src.read(dest(body, r['offset'], src_va), n) == text, 'text differs')
                row['check'] = 'data: text %r, %d bytes' % (text.decode(), n)
            else:
                line, col = struct.unpack('<II', node.read(t + 16, 8))
                if src is not None:
                    mine = struct.unpack('<II', src.read(dest(body, r['offset'], src_va) + 16, 8))
                    need(mine == (line, col), 'panic Location line/column %s, #115 %s' % (mine, (line, col)))
                row['check'] = 'data: panic Location line %d column %d in both builds (file path not compared)' % (line, col)
        out.append(row)
    return out


def pick(src, spec, fields_of):
    hits = []
    for s in src.elf.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] and all(k in s.name for k in spec['symbol']):
            rows = fields_of(s['st_value'], s['st_size'])
            hits.append((s, rows))
    need(len(hits) == 1, '%d probe symbols for %#x' % (len(hits), spec['start']))
    return hits[0]


def from_build(directory, node, fde):
    src = Image(Path(directory) / 'release/probe')
    bodies, records = b'', []
    for spec in TARGETS:
        fn, rows = pick(src, spec, lambda va, size: fields(src, va, size))
        va, size = fn['st_value'], fn['st_size']
        start, end = spec['start'], spec['end']
        need(fde.get(start) == end, '%#x: target FDE extent' % start)
        need(size == end - start, '%#x: source extent %d bytes' % (start, size))
        body = src.read(va, size)
        target = node.read(start, size)
        rows = check_fields(node, fde, start, rows, body, target, src, va)
        result = compare(body, target, rows)
        need(result['relocation_qualified'],
             '%#x: differences outside relocations at %s' % (start, result['non_relocation_difference_offsets']))
        records.append({'start': start, 'end': end, 'function': spec['label'], 'symbol': fn.name, 'source_va': hex(va),
                        'source_offset': len(bodies), 'source_body_sha256': sha(body), 'target_body_sha256': sha(target),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'relocation_bytes': result['relocation_bytes'],
                        'non_relocation_bytes': result['non_relocation_bytes'], 'relocations': rows})
        bodies += body
    return bodies, {'work_item': HERE.name, 'target_sha256': SHA, 'compiler': 'rustc 1.95.0 (59807616e 2026-04-14)',
                    'build': 'build.sh: cargo release, ThinLTO, codegen-units=3 for the probe crate, 16 for dependencies',
                    'records': records}


def recorded(node, fde):
    bodies = (HERE / 'bodies.bin').read_bytes()
    doc = json.loads((HERE / 'census.json').read_text())
    need(doc['target_sha256'] == SHA and len(doc['records']) == len(TARGETS), 'committed census')
    out = []
    for spec, r in zip(TARGETS, doc['records']):
        start, end = spec['start'], spec['end']
        size = end - start
        need((r['start'], r['end']) == (start, end), 'record order')
        body = bodies[r['source_offset']:r['source_offset'] + size]
        need(len(body) == size and sha(body) == r['source_body_sha256'], '%#x: committed body digest' % start)
        target = node.read(start, size)
        need(sha(target) == r['target_body_sha256'] and fde.get(start) == end, '%#x: target body' % start)
        rows = [{k: x[k] for k in ('offset', 'kind', 'width', 'addend', 'symbol')} for x in r['relocations']]
        again = check_fields(node, fde, start, rows, body, target)
        need([x['target'] for x in again] == [x['target'] for x in r['relocations']], '%#x: field destinations' % start)
        result = compare(body, target, rows)
        need(result['relocation_qualified'] and result['raw_equal_bytes'] == r['raw_equal_bytes'],
             '%#x: recorded comparison' % start)
        masked = {o for x in rows for o in range(x['offset'], x['offset'] + 4)}
        flips = 0
        for i in range(size):
            if i not in masked:
                bad = bytearray(body)
                bad[i] ^= 1
                need(not compare(bytes(bad), target, rows)['relocation_qualified'], '%#x: flip at %d accepted' % (start, i))
                flips += 1
        needed = 0
        for j, x in enumerate(rows):
            if body[x['offset']:x['offset'] + 4] != target[x['offset']:x['offset'] + 4]:
                need(not compare(body, target, rows[:j] + rows[j + 1:])['relocation_qualified'],
                     '%#x: mask %d unneeded' % (start, j))
                needed += 1
        out.append((start, end, result, len(rows), flips, needed))
    return out


def build_delta(records, bodies_sha, census_sha):
    need(len(records) == len(TARGETS), 'delta inputs')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    windows = []
    for i, (spec, r) in enumerate(zip(TARGETS, records)):
        need(r['start'] == spec['start'] and r['end'] == spec['end'], 'delta record order')
        windows.append(dict(
            id=WINDOW_PREFIX + '%x' % spec['start'], component='foundation', target='node115',
            label=spec['label'], start=spec['start'], end=spec['end'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=binary, encoding='binary', offset=r['source_offset'], length=spec['end'] - spec['start'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 cargo ThinLTO build: first-party serde derive of Time over chrono 0.4.38 and '
                        'serde_json 1.0.152 (vendored sources)',
            boundary_basis='Complete #115 FDE equal to one linked function outside its %d checked .rela.text fields'
                           % len(r['relocations']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--build', type=Path)
    g.add_argument('--write', type=Path)
    g.add_argument('--recorded', action='store_true')
    a = ap.parse_args()
    node = node_image()
    fde = node_fde(node)
    if a.recorded:
        for start, end, result, n, flips, needed in recorded(node, fde):
            print('recorded: %#x..%#x %d bytes, %d raw-equal, 0 differences outside %d relocation bytes (%d fields)'
                  % (start, end, end - start, result['raw_equal_bytes'], result['relocation_bytes'], n))
            print('  negative controls: %d single-bit flips outside relocations rejected, %d differing fields each needed'
                  % (flips, needed))
        return
    bodies, doc = from_build(a.build or a.write, node, fde)
    text = (json.dumps(doc, indent=2) + '\n').encode()
    for name, data in (('bodies.bin', bodies), ('census.json', text)):
        if a.write:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, 'drift in ' + name)
    for r in doc['records']:
        size = r['end'] - r['start']
        print('%#x: %s' % (r['start'], r['function']))
        print('  build: %s at %s, %d bytes' % (r['symbol'][:60], r['source_va'], size))
        print('  compare: %d / %d raw-equal, 0 differences outside %d relocation bytes'
              % (r['raw_equal_bytes'], size, r['relocation_bytes']))
        for x in r['relocations']:
            print('    +%d kind %d %s -> %s: %s' % (x['offset'], x['kind'], x['symbol'][:50], x['target'], x['check']))


if __name__ == '__main__':
    main()
