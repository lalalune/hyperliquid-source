"""RE-002 #3906: alloy-eip2930 AccessListItem::serialize into serde_json's PrettyFormatter (0x22cf700).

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
START, END = 0x22cf700, 0x22cf87b
SIZE = END - START
WINDOW_PREFIX = 'node115-i3906-eip2930-pretty-'
SYMBOL = ('AccessListItem', '9serialize')
PCREL = (2, 4, 9, 41, 42)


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


def check_fields(node, fde, rows, body, target, src=None, src_va=None):
    out = []
    for r in rows:
        need(r['kind'] in PCREL, 'field kind %d' % r['kind'])
        t = dest(target, r['offset'], START)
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
        else:
            n = string_length(target, r['offset'])
            text = node.read(t, n) if n else None
            if text and all(0x20 <= c < 0x7f for c in text):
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


def from_build(directory, node, fde):
    src = Image(Path(directory) / 'release/eip2930_pretty')
    hits = [s for s in src.elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type'] == 'STT_FUNC' and all(k in s.name for k in SYMBOL)]
    need(len(hits) == 1, '%d probe symbols' % len(hits))
    fn = hits[0]
    va, size = fn['st_value'], fn['st_size']
    need(fde.get(START) == END, 'target FDE extent')
    need(size == SIZE, 'source extent %d bytes' % size)
    body = src.read(va, size)
    target = node.read(START, SIZE)
    rows = check_fields(node, fde, fields(src, va, size), body, target, src, va)
    result = compare(body, target, rows)
    need(result['relocation_qualified'], 'differences outside relocations at %s' % result['non_relocation_difference_offsets'])
    record = {'start': START, 'end': END, 'symbol': fn.name, 'source_va': hex(va), 'source_offset': 0,
              'source_body_sha256': sha(body), 'target_body_sha256': sha(target),
              'raw_equal_bytes': result['raw_equal_bytes'], 'relocation_bytes': result['relocation_bytes'],
              'non_relocation_bytes': result['non_relocation_bytes'], 'relocations': rows}
    return body, {'work_item': HERE.name, 'target_sha256': SHA, 'compiler': 'rustc 1.95.0 (59807616e 2026-04-14)',
                  'build': 'build.sh: cargo release, ThinLTO, codegen-units=3 for the probe crate, 2 for dependencies',
                  'records': [record]}


def recorded(node, fde):
    body = (HERE / 'bodies.bin').read_bytes()
    doc = json.loads((HERE / 'census.json').read_text())
    r, = doc['records']
    need(doc['target_sha256'] == SHA and sha(body) == r['source_body_sha256'], 'committed body digest')
    target = node.read(START, SIZE)
    need(sha(target) == r['target_body_sha256'] and fde.get(START) == END, 'target body')
    rows = [{k: x[k] for k in ('offset', 'kind', 'width', 'addend', 'symbol')} for x in r['relocations']]
    again = check_fields(node, fde, rows, body, target)
    need([x['target'] for x in again] == [x['target'] for x in r['relocations']], 'field destinations')
    result = compare(body, target, rows)
    need(result['relocation_qualified'] and result['raw_equal_bytes'] == r['raw_equal_bytes'], 'recorded comparison')
    masked = {o for x in rows for o in range(x['offset'], x['offset'] + 4)}
    flips = 0
    for i in range(SIZE):
        if i not in masked:
            bad = bytearray(body)
            bad[i] ^= 1
            need(not compare(bytes(bad), target, rows)['relocation_qualified'], 'flip at %d accepted' % i)
            flips += 1
    dropped = 0
    for j, x in enumerate(rows):
        if body[x['offset']:x['offset'] + 4] != target[x['offset']:x['offset'] + 4]:
            need(not compare(body, target, rows[:j] + rows[j + 1:])['relocation_qualified'], 'mask %d unneeded' % j)
            dropped += 1
    return result, flips, dropped


def build_delta(records, bodies_sha, census_sha):
    r, = records
    need(r['source_body_sha256'] == bodies_sha and r['start'] == START, 'delta inputs')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '22cf700', component='foundation', target='node115', dependency='vendored-crates',
        label='alloy-eip2930 0.2.4 AccessListItem::serialize, serde_json 1.0.154 PrettyFormatter into Vec<u8> (0x22cf700)',
        start=START, end=END, target_body_sha256=r['target_body_sha256'],
        source=dict(path=binary, encoding='binary', offset=0, length=SIZE, body_sha256=bodies_sha),
        source_kind='Rust 1.95.0 cargo ThinLTO build of published crates (alloy-eip2930 0.2.4, serde_json 1.0.154)',
        boundary_basis='Complete #115 FDE equal to one linked function outside its %d checked .rela.text fields'
                       % len(r['relocations']),
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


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
        result, flips, dropped = recorded(node, fde)
        print('recorded: %#x..%#x %d bytes, %d raw-equal, 0 differences outside %d relocation bytes'
              % (START, END, SIZE, result['raw_equal_bytes'], result['relocation_bytes']))
        print('negative controls: %d single-bit flips outside relocations rejected, %d differing fields each needed'
              % (flips, dropped))
        return
    body, doc = from_build(a.build or a.write, node, fde)
    text = (json.dumps(doc, indent=2) + '\n').encode()
    for name, data in (('bodies.bin', body), ('census.json', text)):
        if a.write:
            (HERE / name).write_bytes(data)
        need((HERE / name).read_bytes() == data, 'drift in ' + name)
    r = doc['records'][0]
    print('build: %s at %s, %d bytes' % (r['symbol'][:60], r['source_va'], SIZE))
    print('compare: %d / %d raw-equal, 0 differences outside %d relocation bytes'
          % (r['raw_equal_bytes'], SIZE, r['relocation_bytes']))
    for x in r['relocations']:
        print('  +%d kind %d %s -> %s: %s' % (x['offset'], x['kind'], x['symbol'][:50], x['target'], x['check']))


if __name__ == '__main__':
    main()
