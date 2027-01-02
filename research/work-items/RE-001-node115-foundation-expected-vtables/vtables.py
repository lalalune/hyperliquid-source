'''RE-001 #3906: compare the open dyn serde::de::Expected vtables that foundation code references with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the
crate in crate/ (cargo build --release, rustc 1.95.0, ThinLTO, serde_core 1.0.229); it is read as
data too. The rip-relative displacement of the string in each fmt body (bytes 14..18) is the only
masked code field. Default mode recomputes every
row and checks records.json, vtables.bin and the data-window shard; --write regenerates them and
refreshes targets.tsv (the open vtable-shaped targets of the foundation data closure, with the owner of
the code window that starts at each slot target, read from the registry at --write time).
'''
import argparse
import hashlib
import io
import json
import re
import struct

import capstone
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/foundation-expected-vtables.json'
CLOSURE = ROOT / 'research/work-items/RE-001-node115-foundation-data-closure/refs.tsv'
R_X86_64_64, R_X86_64_PC32, R_RELATIVE = 1, 2, 8
LABEL = 'dyn serde_core::de::Expected vtable of a visitor expecting %s (%s)'
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def shape(body, va, read):
    """Masked rip-relative displacement offsets, and the texts the body loads with a length in edx."""
    mask, targets, length = set(), [], None
    for i in CS.disasm(body, va):
        if i.disp_offset and 'rip' in i.op_str:
            mask |= set(range(i.address - va + i.disp_offset, i.address - va + i.disp_offset + i.disp_size))
            if i.mnemonic == 'lea':
                targets.append(i.address + i.size + i.disp)
        if i.mnemonic == 'mov' and re.fullmatch(r'edx, (0x[0-9a-f]+|[0-9]+)', i.op_str):
            length = int(i.op_str.split(', ')[1], 0)
    if length is None or not targets:
        return None
    return mask, [read(t, length) for t in targets]


def ours():
    """Every single-method vtable of ours.elf whose slot is an Expected::fmt or Debug::fmt of the crate."""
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
    out = []
    for place, (kind, fn) in sorted(dyn.items()):
        name = funcs[fn].name if fn in funcs else ''
        trait = re.search(r'foundation_expected_vtables.*(Expected).*3fmt', name)
        if kind != R_RELATIVE or not trait:
            continue
        va = place - 24
        slots = {p - va: dyn[p] for p in range(va, va + 32) if p in dyn}
        assert slots == {24: (R_RELATIVE, fn)}, hex(va)
        body = read(fn, funcs[fn]['st_size'])
        mask, texts = shape(body, fn, read)
        out.append(dict(vtable=read(va, 32), vtable_va=va, fmt=name, trait=trait[1], body=body, mask=mask, texts=texts))
    return out


def write_targets():
    """Snapshot the open vtable-shaped closure targets and the owner of the code window at each slot."""
    import glob
    starts = {}
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(f).read_text(encoding="utf-8")).get('windows', []):
            if w.get('target') == 'node115':
                starts[w['start']] = (w['id'], w.get('component') or '', w.get('dependency') or '')
    covered = []
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    for f in [None] + index['shards']:
        doc = index if f is None else json.loads((ROOT / f).read_text(encoding="utf-8"))
        if f is not None and ROOT / f == SHARD:
            continue
        covered += [(w['address'], w['address'] + w['size']) for w in doc.get('data_windows', []) if w.get('target') == 'node115']
    img = ownership.Image(ownership.TARGET.read_bytes())
    lines = ['vtable@slot@slot_window@component@dependency'.replace('@', '\t')]
    for row in CLOSURE.read_text(encoding="utf-8").splitlines()[1:]:
        col = row.split('\t')
        ours = col[4].startswith('node115-fdc-expected-vtable-')  # already registered by this packet
        if not ours and (col[2] != 'open' or not col[3].startswith('vtable-shaped')):
            continue
        va = int(col[0], 16)
        fn = img.relative.get(va + 24)
        if fn in starts and not any(lo < va + 32 and va < hi for lo, hi in covered):
            lines.append('%s\t%s\t%s' % (col[0], hex(fn), '\t'.join(starts[fn])))
    (HERE / 'targets.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")


def targets():
    rows = [l.split('\t') for l in (HERE / 'targets.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    return {int(r[0], 16): dict(slot=int(r[1], 16), window=r[2], component=r[3], dependency=r[4]) for r in rows}


def node_rows(img):
    """Every listed node vtable [0, 0, 1, fn] whose only dynamic relocation is RELATIVE at offset 24."""
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    out = []
    listed = targets()
    for place, fn in sorted(img.relative.items()):
        va = place - 24
        if va not in listed or listed[va]['slot'] != fn:
            continue
        if any(p in img.relative for p in range(va, va + 32) if p != place):
            continue
        try:
            words = struct.unpack('<4Q', read(va, 32))
        except ValueError:  # vtable start outside the mapped file image (.bss neighbours)
            continue
        if words != (0, 0, 1, 0):
            continue
        out.append(dict(va=va, fn=fn, read=read))
    return out


def build():
    """Pair each node vtable with the rebuilt one whose bytes, slot body and texts are equal."""
    img = ownership.Image(ownership.TARGET.read_bytes())
    mine = ours()
    blob = b''.join(o['vtable'] for o in mine)
    rows = []
    for r in node_rows(img):
        node = r['read'](r['va'], 32)
        dyn = {p - r['va']: img.relative[p] for p in range(r['va'], r['va'] + 32) if p in img.relative}
        hits = []
        for k, o in enumerate(mine):
            body = r['read'](r['fn'], len(o['body']))
            got = shape(body, r['fn'], r['read'])
            if node != o['vtable'] or not got or got[1] != o['texts'] or got[0] != o['mask']:
                continue
            if all(a == b for i, (a, b) in enumerate(zip(body, o['body'])) if i not in o['mask']):
                hits.append(k)
        if not hits:
            continue
        k, = hits
        o = mine[k]
        own = targets()[r['va']]
        rows.append(dict(
            address=hex(r['va']), trait=o['trait'], component=own['component'], dependency=own['dependency'],
            slot_window=own['window'], texts=[t.decode() for t in o['texts']],
            slot_target=hex(r['fn']), ours_fmt=o['fmt'], ours_vtable=hex(o['vtable_va']),
            node_words=list(struct.unpack('<4Q', node)), ours_words=list(struct.unpack('<4Q', o['vtable'])),
            node_dynamic_relocations={str(k): hex(v) for k, v in dyn.items()},
            vtable_bytes_equal=True, fmt_length=len(o['body']), fmt_masked_offsets=sorted(o['mask']),
            fmt_equal_outside_relocation=True, source_offset=32 * k,
            relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=r['fn'])]))
    return rows, blob, [o['fmt'] for o in mine]


def shard(rows):
    windows = []
    for i, r in enumerate(rows):
        windows.append({
            'id': 'node115-fdc-expected-vtable-%s' % r['address'][2:], 'target': 'node115', 'component': r['component'],
            **({'dependency': r['dependency']} if r['dependency'] else {}),
            'label': LABEL % ('`%s`' % r['texts'][0], r['address']),
            'section': '.data.rel.ro', 'address': int(r['address'], 16), 'size': 32,
            'target_body_sha256': r['node_sha256'],
            'source': {'path': REL + '/vtables.bin', 'encoding': 'binary', 'offset': r['source_offset'], 'length': 32,
                       'body_sha256': r['ours_sha256']},
            'source_kind': 'rustc 1.95.0 compiled vtable (crate in ' + REL + '/crate)',
            'boundary_basis': 'Complete rebuilt single-method vtable: null drop, size, align and one %s::fmt slot' % r['trait'],
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['vtables', i, 'relocations']}})
    return {'schema_version': 1, 'windows': [], 'data_windows': windows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        write_targets()
    rows, blob, names = build()
    img = ownership.Image(ownership.TARGET.read_bytes())
    for r in rows:
        r['node_sha256'] = sha(img.data[img.offset(int(r['address'], 16)):img.offset(int(r['address'], 16)) + 32])
        r['ours_sha256'] = sha(blob[r['source_offset']:r['source_offset'] + 32])
    records = {'target_sha256': ownership.SHA, 'issue': 3906, 'ours_elf_sha256': sha((HERE / 'ours.elf').read_bytes()),
               'ours_slots': names, 'vtables': rows}
    text = json.dumps(records, indent=1) + '\n'
    doc = json.dumps(shard(rows), indent=1) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text, encoding="utf-8")
        (HERE / 'vtables.bin').write_bytes(blob)
        SHARD.write_text(doc, encoding="utf-8")
    if (HERE / 'records.json').read_text(encoding="utf-8") != text or (HERE / 'vtables.bin').read_bytes() != blob:
        raise ValueError('records.json or vtables.bin differs from the recomputation')
    if SHARD.read_text(encoding="utf-8") != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('ours.elf', records['ours_elf_sha256'], 'rebuilt vtables', len(names))
    for r in rows:
        print(r['address'], r['slot_target'], '%-8s %-14s' % (r['trait'], r['component'] + ('/' + r['dependency'] if r['dependency'] else '')), 'words', r['node_words'][:3],
              'dyn', r['node_dynamic_relocations'], 'fmt', r['fmt_length'], 'masked', r['fmt_masked_offsets'], 'texts', r['texts'])
    good = sum(r['vtable_bytes_equal'] and r['fmt_equal_outside_relocation'] and
               r['node_dynamic_relocations'] == {'24': r['slot_target']} for r in rows)
    print('vtables', len(rows), 'equal with matching slot', good, 'bytes', 32 * len(rows))
    if good != len(rows):
        raise ValueError('a vtable differs')


if __name__ == '__main__':
    main()
