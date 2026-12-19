'''RE-006 #3915: compare the dyn serde::de::Expected vtables of orderbook visitors with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the
crate in crate/ (cargo build --release, rustc 1.95.0, ThinLTO, serde_core 1.0.229); it is read as
data too. The rip-relative displacement of the string in each fmt body (bytes 14..18) is the only
masked code field. Default mode recomputes every
row and checks records.json, vtables.bin and the data-window shard; --write regenerates them.
'''
import argparse
import csv
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/fp-orderbook-expected-vtables.json'
R_X86_64_64, R_X86_64_PC32, R_RELATIVE = 1, 2, 8
SHAPE = [0x48, 0x8b, 0x3e, 0x48, 0x8b, 0x46, 0x08, 0x48, 0x8b, 0x40, 0x18, 0x48, 0x8d, 0x35]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def node_rows(img):
    '''Vtables of data.tsv with no drop, size 0, align 1 and one method of the write_str shape.

    Other visitors of this shape (risk PerpData, assets SideMap and Spot, dependency field
    identifiers, booleans and errors) are left out by build(): the crate builds orderbook types only.
    '''
    out = []
    with (HERE.parent / 'RE-006-i3915-orderbook-data-inventory/data.tsv').open() as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            if row['kind'] != 'vtable' or row['drop'] not in ('0', '-') or (row['size'], row['align']) != ('0', '1'):
                continue
            methods = row['methods'].split(',')
            if len(methods) != 1:
                continue
            va, fn = int(row['address'], 16), int(methods[0], 16)
            body = img.data[img.offset(fn):img.offset(fn) + 25]
            if list(body[:14]) != SHAPE or body[18] != 0xba or body[23:] != bytes([0xff, 0xe0]):
                continue
            text = fn + 18 + struct.unpack_from('<i', body, 14)[0]
            length, = struct.unpack_from('<I', body, 19)
            out.append(dict(va=va, fn=fn, body=body, text=img.data[img.offset(text):img.offset(text) + length].decode()))
    return out


def ours():
    """Map the expecting text to (vtable bytes, slot, fmt symbol, fmt body) from the linked ours.elf."""
    data = (HERE / 'ours.elf').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']

    def read(va, n):
        s, = [s for s in sections if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']]
        return data[s['sh_offset'] + va - s['sh_addr']:s['sh_offset'] + va - s['sh_addr'] + n]
    dyn = {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        assert r['r_offset'] not in dyn
        dyn[r['r_offset']] = (r['r_info_type'], r['r_addend'])
    funcs = {f['st_value']: f for f in elf.get_section_by_name('.symtab').iter_symbols() if f['st_info']['type'] == 'STT_FUNC'}
    out = {}
    for sym in funcs.values():
        if not re.search(r'ob_expected_vtables\d+expected_\d+$', sym.name):
            continue
        code = read(sym['st_value'], 7)
        assert code[:3] == bytes([0x48, 0x8d, 0x15])
        va = sym['st_value'] + 7 + struct.unpack_from('<i', code, 3)[0]
        slots = {p - va: dyn[p] for p in range(va, va + 32) if p in dyn}
        (offset, (kind, fn)), = slots.items()
        assert offset == 24 and kind == R_RELATIVE
        fsym = funcs[fn]
        body = read(fn, fsym['st_size'])
        assert len(body) == 25 and list(body[:14]) == SHAPE
        text = read(fn + 18 + struct.unpack_from('<i', body, 14)[0], struct.unpack_from('<I', body, 19)[0]).decode()
        assert text not in out
        out[text] = dict(vtable=read(va, 32), vtable_va=va, vtable_relocation=(offset, kind), fmt=fsym.name, body=body,
                         body_relocation=14)
    return out


def build():
    img = ownership.Image(ownership.TARGET.read_bytes())
    mine = ours()
    names = sorted(mine)
    blob = b''.join(mine[n]['vtable'] for n in names)
    rows = []
    for r in [r for r in node_rows(img) if r['text'] in mine]:
        o = mine[r['text']]
        node = img.data[img.offset(r['va']):img.offset(r['va']) + 32]
        dyn = {p - r['va']: img.relative[p] for p in range(r['va'], r['va'] + 32) if p in img.relative}
        mask = set(range(o['body_relocation'], o['body_relocation'] + 4))
        rows.append(dict(
            address=hex(r['va']), text=r['text'], slot_target=hex(r['fn']), ours_fmt=o['fmt'], ours_vtable=hex(o['vtable_va']),
            node_words=list(struct.unpack('<4Q', node)), ours_words=list(struct.unpack('<4Q', o['vtable'])),
            node_dynamic_relocations={str(k): hex(v) for k, v in dyn.items()},
            ours_relocation=dict(offset=o['vtable_relocation'][0], kind=o['vtable_relocation'][1]),
            vtable_bytes_equal=node == o['vtable'],
            fmt_length=[len(r['body']), len(o['body'])],
            fmt_equal_outside_relocation=len(r['body']) == len(o['body']) and all(
                a == b for i, (a, b) in enumerate(zip(r['body'], o['body'])) if i not in mask),
            fmt_relocation_offset=o['body_relocation'],
            source_offset=32 * names.index(r['text']),
            relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=r['fn'])]))
    return rows, blob, names


def shard(rows):
    windows = []
    for i, r in enumerate(rows):
        windows.append({
            'id': 'node115-ob-expected-vtable-' + r['address'][2:], 'target': 'node115', 'component': 'orderbook',
            'label': '<%sVisitor as serde_core::de::Expected> vtable (%s)' % (r['text'].split()[1], r['address']),
            'section': '.data.rel.ro', 'address': int(r['address'], 16), 'size': 32,
            'target_body_sha256': r['node_sha256'],
            'source': {'path': REL + '/vtables.bin', 'encoding': 'binary', 'offset': r['source_offset'], 'length': 32,
                       'body_sha256': r['ours_sha256']},
            'source_kind': 'rustc 1.95.0 compiled vtable (crate in ' + REL + '/crate)',
            'boundary_basis': 'Complete rebuilt vtable input section: null drop, size 0, align 1, one Expected::fmt slot',
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['vtables', i, 'relocations']}})
    return {'schema_version': 1, 'windows': [], 'data_windows': windows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    rows, blob, names = build()
    img = ownership.Image(ownership.TARGET.read_bytes())
    for r in rows:
        r['node_sha256'] = sha(img.data[img.offset(int(r['address'], 16)):img.offset(int(r['address'], 16)) + 32])
        r['ours_sha256'] = sha(blob[r['source_offset']:r['source_offset'] + 32])
    records = {'target_sha256': ownership.SHA, 'issue': 3915, 'ours_elf_sha256': sha((HERE / 'ours.elf').read_bytes()),
               'ours_texts': names, 'vtables': rows}
    text = json.dumps(records, indent=1) + '\n'
    doc = json.dumps(shard(rows), indent=1) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text)
        (HERE / 'vtables.bin').write_bytes(blob)
        SHARD.write_text(doc)
    if (HERE / 'records.json').read_text() != text or (HERE / 'vtables.bin').read_bytes() != blob:
        raise ValueError('records.json or vtables.bin differs from the recomputation')
    if SHARD.read_text() != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('ours.elf', records['ours_elf_sha256'], 'visitors', len(names))
    for r in rows:
        print(r['address'], r['slot_target'], '%-26s' % r['text'], 'words', r['node_words'][:3], 'dyn', r['node_dynamic_relocations'],
              'vtable_equal', r['vtable_bytes_equal'], 'fmt', r['fmt_length'], 'fmt_equal_outside_reloc', r['fmt_equal_outside_relocation'])
    good = sum(r['vtable_bytes_equal'] and r['fmt_equal_outside_relocation'] and
               r['node_dynamic_relocations'] == {'24': r['slot_target']} for r in rows)
    print('vtables', len(rows), 'equal with matching slot', good, 'bytes', 32 * len(rows))
    if good != len(rows):
        raise ValueError('a vtable differs')


if __name__ == '__main__':
    main()
