'''RE-001 #3906: `dyn FnMut(&OnceState)` vtables that foundation code references, compared with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the crate
in crate/ (rustc 1.95.0, ThinLTO, 16 codegen units); it is read as data too. std's Once::call_once,
call_once_force and LazyLock::force hand the Once queue a closure that captures `&mut Option<F>`, as a
`&mut dyn FnMut(&OnceState)`. Its vtable is 40 bytes: [drop 0, size 8, align 8, call_once vtable shim,
call_mut]. A node object pairs with the rebuilt Once::call_once vtable when its 24 header bytes are equal,
both method words are zero-filled, its only dynamic relocations in the 40 bytes are R_X86_64_RELATIVE at
+24 and +32, and each points at the start of a registered code window whose label names Once, FnOnce or
call_once and does not say "unmatched". The method identity rests on those windows; the rebuild proves
the header bytes and the relocation layout. Default mode recomputes every row and checks records.json,
vtables.bin and the data-window shard; --write regenerates them and refreshes targets.tsv.
'''
import argparse
import glob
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
SHARD = ROOT / 'research/data-windows/foundation-once-vtables.json'
CLOSURE = ROOT / 'research/work-items/RE-001-node115-foundation-data-closure/refs.tsv'
R_RELATIVE = 8
SIZE = 40
SHIM = r'^_RNSNvYNCINvMs0_NtNtCs\w+_3std4sync4onceNtBd_4Once(9call_once|15call_once_force)NC(I?)NvM?\w*'
NAMES = dict([('9call_once', 'Once::call_once'), ('15call_once_force', 'Once::call_once_force')])
SLOT = re.compile(r'Once|FnOnce|call_once')
LABEL = 'dyn FnMut(&OnceState) vtable (null drop, size 8, align 8; call_once shim %s, call_mut %s) of a Once initialiser (%s)'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ours():
    """The rebuilt Once::call_once and LazyLock::force (call_once_force) closure vtables."""
    data = (HERE / 'ours.elf').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']

    def read(va, n):
        s, = [s for s in sections if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']]
        return data[s['sh_offset'] + va - s['sh_addr']:s['sh_offset'] + va - s['sh_addr'] + n]
    dyn = dict((r['r_offset'], (r['r_info_type'], r['r_addend'])) for r in elf.get_section_by_name('.rela.dyn').iter_relocations())
    funcs = dict((f['st_value'], f.name) for f in elf.get_section_by_name('.symtab').iter_symbols() if f['st_info']['type'] == 'STT_FUNC')
    out = []
    for place, (kind, fn) in sorted(dyn.items()):
        m = re.search(SHIM, funcs.get(fn, ''))
        if kind != R_RELATIVE or not m or not ('foundation_once_vtables' in funcs[fn] or 'lazy_lock' in funcs[fn]):
            continue
        va = place - 24
        slots = dict((p - va, dyn[p]) for p in range(va, va + SIZE) if p in dyn)
        assert sorted(slots) == [24, 32] and all(k == R_RELATIVE for k, _ in slots.values()), hex(va)
        out.append(dict(vtable=read(va, SIZE), va=va, shim=funcs[fn], call_mut=funcs.get(slots[32][1], ''),
                        kind=NAMES[m[1]]))
    assert sorted(o['kind'] for o in out) == ['Once::call_once', 'Once::call_once_force'], [o['kind'] for o in out]
    assert len(set(o['vtable'] for o in out)) == 1
    return out


def windows():
    starts = dict()
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(f).read_text(encoding="utf-8")).get('windows', []):
            if w.get('target') == 'node115':
                starts[w['start']] = w
    return starts


def covered():
    spans = []
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    for f in [None] + index['shards']:
        doc = index if f is None else json.loads((ROOT / f).read_text(encoding="utf-8"))
        if f is not None and ROOT / f == SHARD:
            continue
        spans += [(w['address'], w['address'] + w['size']) for w in doc.get('data_windows', []) if w.get('target') == 'node115']
    return spans


def write_targets(img):
    starts, spans = windows(), covered()
    lines = ['vtable\tshim\tshim_window\tcall_mut\tcall_mut_window\tcomponent\tdependency\tshim_label\tcall_mut_label']
    for row in CLOSURE.read_text(encoding="utf-8").splitlines()[1:]:
        col = row.split('\t')
        ours = col[4].startswith('node115-fdc-once-vtable-')  # already registered by this packet
        if not ours and (col[2] != 'open' or not col[3].startswith('vtable-shaped')):
            continue
        va = int(col[0], 16)
        a, b = starts.get(img.relative.get(va + 24)), starts.get(img.relative.get(va + 32))
        if a is None or b is None or any(lo < va + SIZE and va < hi for lo, hi in spans):
            continue
        la, lb = a.get('label', ''), b.get('label', '')
        if 'unmatched' in (la + lb).lower() or not SLOT.search(la) or not SLOT.search(lb):
            continue
        lines.append('\t'.join([col[0], hex(a['start']), a['id'], hex(b['start']), b['id'], b.get('component') or '',
                                b.get('dependency') or '', la.replace('\t', ' ')[:160], lb.replace('\t', ' ')[:160]]))
    (HERE / 'targets.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")


def build(img):
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    mine = ours()
    ref = [o for o in mine if o['kind'] == 'Once::call_once'][0]
    blob = ref['vtable']
    rows, refused = [], []
    for line in (HERE / 'targets.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        va_s, a_s, a_id, b_s, b_id, comp, dep, la, lb = line.split('\t')
        va, a, b = int(va_s, 16), int(a_s, 16), int(b_s, 16)
        node = read(va, SIZE)
        dyn = dict((p - va, img.relative[p]) for p in range(va, va + SIZE) if p in img.relative)
        why = None
        if dyn != dict([(24, a), (32, b)]):
            why = 'dynamic relocations %s' % dyn
        elif node[:24] != blob[:24] or node[24:] != bytes(16) or blob[24:] != bytes(16):
            why = 'header differs %s' % (struct.unpack('<3Q', node[:24]),)
        if why:
            refused.append((va_s, why))
            continue
        rows.append(dict(
            address=va_s, component=comp, dependency=dep, shim=a_s, shim_window=a_id, call_mut=b_s, call_mut_window=b_id,
            shim_label=la, call_mut_label=lb, node_words=list(struct.unpack('<5Q', node)),
            node_dynamic_relocations=dict((str(k), hex(v)) for k, v in dyn.items()), header_bytes_equal=True,
            source_offset=0, node_sha256=sha(node), ours_sha256=sha(blob),
            relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=a), dict(offset=32, width=8, kind=R_RELATIVE, addend=b)]))
    return rows, refused, blob, [[o['kind'], hex(o['va']), o['shim'], o['call_mut']] for o in mine]


def shard(rows):
    out = []
    for i, r in enumerate(rows):
        w = dict(id='node115-fdc-once-vtable-%s' % r['address'][2:], target='node115', component=r['component'])
        if r['dependency']:
            w['dependency'] = r['dependency']
        w.update(
            label=LABEL % (r['shim'], r['call_mut'], r['address']),
            section='.data.rel.ro', address=int(r['address'], 16), size=SIZE, target_body_sha256=r['node_sha256'],
            source=dict(path=REL + '/vtables.bin', encoding='binary', offset=0, length=SIZE, body_sha256=r['ours_sha256']),
            source_kind='rustc 1.95.0 compiled Once::call_once closure vtable (crate in %s/crate); both method words are '
                        'zero-filled R_X86_64_RELATIVE slots whose addends come from the #115 .rela.dyn' % REL,
            boundary_basis='Complete dyn FnMut(&OnceState) vtable: null drop, size, align, call_once shim and call_mut, '
                           'each slot the start of a registered code window naming Once or FnOnce',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['vtables', i, 'relocations']))
        out.append(w)
    return dict(schema_version=1, windows=[], data_windows=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    img = ownership.Image(ownership.TARGET.read_bytes())
    if args.write:
        write_targets(img)
    rows, refused, blob, rebuilt = build(img)
    records = dict(target_sha256=ownership.SHA, issue=3906, ours_elf_sha256=sha((HERE / 'ours.elf').read_bytes()),
                   rebuilt=rebuilt, refused=refused, vtables=rows)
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
    print('ours.elf', records['ours_elf_sha256'])
    for k in rebuilt:
        print('rebuilt', *k)
    for r in rows:
        print(r['address'], '%-22s' % (r['component'] + ('/' + r['dependency'] if r['dependency'] else '')),
              'words', r['node_words'][:3], 'dyn', r['node_dynamic_relocations'], 'shim', r['shim_window'], 'call_mut', r['call_mut_window'])
    for va, why in refused:
        print('refused', va, why)
    comps = dict()
    for r in rows:
        comps[r['component']] = comps.get(r['component'], 0) + 1
    print('owners', ' '.join('%s=%d' % kv for kv in sorted(comps.items())))
    print('vtables', len(rows), 'bytes', SIZE * len(rows), 'refused', len(refused))


if __name__ == '__main__':
    main()
