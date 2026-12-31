'''RE-011 #3912: compare the dyn serde::de::Expected vtables of action-wire visitors with rebuilt ones.

Script of RE-011-i3917-bridge-expected-vtables with the component, crate, shard and label changed.

The captured binary is read as data and never run. ours.elf is the linked release build of the
crate in crate/ (cargo build --release, rustc 1.95.0, ThinLTO, serde_core 1.0.229); it is read as
data too. The rip-relative displacement of the string in each fmt body (bytes 14..18) is the only
masked code field. Default mode recomputes every
row and checks records.json, vtables.bin and the data-window shard; --write regenerates them.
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
SHARD = ROOT / 'research/data-windows/fp-action-wire-expected-vtables.json'
R_X86_64_64, R_X86_64_PC32, R_RELATIVE = 1, 2, 8
LABELS = {'Expected': '<visitor expecting "%s" as serde_core::de::Expected> vtable (%s)'}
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
        trait = re.search(r'action_wire_expected_vtables.*(Expected).*3fmt', name)
        if kind != R_RELATIVE or not trait:
            continue
        va = place - 24
        slots = {p - va: dyn[p] for p in range(va, va + 32) if p in dyn}
        assert slots == {24: (R_RELATIVE, fn)}, hex(va)
        body = read(fn, funcs[fn]['st_size'])
        mask, texts = shape(body, fn, read)
        out.append(dict(vtable=read(va, 32), vtable_va=va, fmt=name, trait=trait[1], body=body, mask=mask, texts=texts))
    return out


def node_rows(img):
    """Every node vtable [0, 0, 1, fn] whose only dynamic relocation is RELATIVE at offset 24."""
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    out = []
    for place, fn in sorted(img.relative.items()):
        va = place - 24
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


def slot_owners():
    """Registered node115 code windows by start: (component, dependency tag)."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    out = dict()
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            out.setdefault(w['start'], (w['component'], w.get('dependency')))
    return out


def registered_elsewhere():
    """Extents of node115 windows that other packets registered: every file both registries list (the
    registry itself and its shards, data and code windows), except this packet's shard."""
    out = []
    for reg in ('research/byte-windows.json', 'research/data-windows.json'):
        root = json.loads((ROOT / reg).read_text())
        for rel in [reg] + list(root.get('shards', [])):
            if ROOT / rel == SHARD:
                continue
            d = json.loads((ROOT / rel).read_text())
            for key in ('windows', 'data_windows'):
                for w in (d.get(key) or []) if isinstance(d, dict) else []:
                    if isinstance(w, dict) and w.get('target') == 'node115':
                        s = w.get('start', w.get('address'))
                        e = w['end'] if 'end' in w else s + w['size']
                        out.append((s, e, w['id']))
    return out


def build():
    """Pair each node vtable with the rebuilt one whose bytes, slot body and texts are equal."""
    img = ownership.Image(ownership.TARGET.read_bytes())
    mine = ours()
    slots = slot_owners()
    skipped = []
    taken = registered_elsewhere()
    already = []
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
        if slots.get(r['fn']) != ('action-wire', None):
            skipped.append(hex(r['va']))
            continue
        other = [t[2] for t in taken if t[0] < r['va'] + 32 and r['va'] < t[1]]
        if other:
            already.append('%s=%s' % (hex(r['va']), other[0]))
            continue
        k, = hits
        o = mine[k]
        name = o['texts'][0].decode()
        rows.append(dict(
            address=hex(r['va']), trait=o['trait'], type=name, texts=[t.decode() for t in o['texts']],
            slot_target=hex(r['fn']), ours_fmt=o['fmt'], ours_vtable=hex(o['vtable_va']),
            node_words=list(struct.unpack('<4Q', node)), ours_words=list(struct.unpack('<4Q', o['vtable'])),
            node_dynamic_relocations={str(k): hex(v) for k, v in dyn.items()},
            vtable_bytes_equal=True, fmt_length=len(o['body']), fmt_masked_offsets=sorted(o['mask']),
            fmt_equal_outside_relocation=True, source_offset=32 * k,
            relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=r['fn'])]))
    print('text matches skipped because the slot function is not an untagged action-wire window:', len(skipped), ' '.join(skipped))
    print('vtables already registered by another data window, not registered here:', len(already), ' '.join(already))
    return rows, blob, [o['fmt'] for o in mine]


def shard(rows):
    windows = []
    for i, r in enumerate(rows):
        windows.append({
            'id': 'node115-action-wire-%s-vtable-%s' % (r['trait'].lower(), r['address'][2:]), 'target': 'node115', 'component': 'action-wire',
            'label': LABELS[r['trait']] % (r['type'], r['address']),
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
    rows, blob, names = build()
    img = ownership.Image(ownership.TARGET.read_bytes())
    for r in rows:
        r['node_sha256'] = sha(img.data[img.offset(int(r['address'], 16)):img.offset(int(r['address'], 16)) + 32])
        r['ours_sha256'] = sha(blob[r['source_offset']:r['source_offset'] + 32])
    records = {'target_sha256': ownership.SHA, 'issue': 3912, 'ours_elf_sha256': sha((HERE / 'ours.elf').read_bytes()),
               'ours_slots': names, 'vtables': rows}
    text = json.dumps(records, indent=1, sort_keys=True) + '\n'
    doc = json.dumps(shard(rows), indent=1, sort_keys=True) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text)
        (HERE / 'vtables.bin').write_bytes(blob)
        SHARD.write_text(doc)
    if (HERE / 'records.json').read_text() != text or (HERE / 'vtables.bin').read_bytes() != blob:
        raise ValueError('records.json or vtables.bin differs from the recomputation')
    if SHARD.read_text() != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('ours.elf', records['ours_elf_sha256'], 'rebuilt vtables', len(names))
    for r in rows:
        print(r['address'], r['slot_target'], '%-8s %-40s' % (r['trait'], r['type']), 'words', r['node_words'][:3],
              'dyn', r['node_dynamic_relocations'], 'fmt', r['fmt_length'], 'masked', r['fmt_masked_offsets'], 'texts', r['texts'])
    good = sum(r['vtable_bytes_equal'] and r['fmt_equal_outside_relocation'] and
               r['node_dynamic_relocations'] == {'24': r['slot_target']} for r in rows)
    print('vtables', len(rows), 'equal with matching slot', good, 'bytes', 32 * len(rows))
    if good != len(rows):
        raise ValueError('a vtable differs')


if __name__ == '__main__':
    main()
