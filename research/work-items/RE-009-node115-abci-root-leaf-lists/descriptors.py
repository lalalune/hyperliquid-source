'''Compare the item descriptors (&dyn Visit vtables) that the 140 matched root visitors of RE-002-node115-elf-root-shapes
name with the descriptors rustc emits for the same visitor in the model build.

  descriptors.py --objects DIR   pair every #115 visitor record with its model root_N body in DIR (leaves.py --build DIR),
                                 follow each PC32 relocation to a 40-byte model descriptor and record the #115 descriptor
                                 it names (descriptors.bin, descriptors.json)
  descriptors.py --verify        check every descriptor against #115 and the owner rule (default)
  descriptors.py --register      write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, bisect, collections, io, json, re, struct, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import leaves

ROOT, MODEL, SHA, NL, digest = leaves.ROOT, leaves.MODEL, leaves.SHA, leaves.NL, leaves.digest
REL = leaves.REL
SHARD = 'research/data-windows/fp-abci-root-descriptors.json'
PC32 = 2


def model_bodies(directory):
    out = {}
    blocks = re.findall(r'roots! \{\n(.*?)\n\}', (MODEL / 'shapes.rs').read_text(), re.S)
    for payload, block in zip(('large', 'small'), blocks, strict=True):
        types = dict((int(n), t) for n, t in re.findall(r'root_(\d+), size_\1: (.+);', block))
        paths = sorted((directory / payload / 'objects').glob('*.rcgu.o'))
        if len(paths) != 1:
            raise ValueError(payload + ' objects')
        elf = ELFFile(io.BytesIO(paths[0].read_bytes()))
        symtab = elf.get_section_by_name('.symtab')
        for sym in symtab.iter_symbols():
            m = re.fullmatch(r'root_(\d+)', sym.name)
            if not m or not isinstance(sym['st_shndx'], int):
                continue
            sec = elf.get_section(sym['st_shndx'])
            rela = elf.get_section_by_name('.rela' + sec.name)
            descs = []
            for r in sorted(rela.iter_relocations(), key=lambda r: r['r_offset']):
                if r['r_info_type'] != PC32:
                    continue
                ref = symtab.get_symbol(r['r_info_sym'])
                target = elf.get_section(ref['st_shndx'])
                at = ref['st_value'] + r['r_addend'] + 4
                if not target.name.startswith('.data.rel.ro') or target.data_size != 40 or at != 0:
                    continue
                inner = elf.get_section_by_name('.rela' + target.name)
                relocs = sorted((x['r_offset'], x['r_info_type'], symtab.get_symbol(x['r_info_sym']).name)
                                for x in (inner.iter_relocations() if inner else []))
                descs.append(dict(offset=r['r_offset'], addend=r['r_addend'], body=target.data(),
                                  relocs=[x[0] for x in relocs], kinds=[x[1] for x in relocs], symbols=[x[2] for x in relocs]))
            out[(payload, int(m[1]))] = dict(type=types[int(m[1])], body=sec.data(), descriptors=descs)
    return out


def objects(directory):
    node = leaves.Node()
    shapes = json.loads((MODEL / 'records.json').read_text())
    bodies = model_bodies(directory)
    large = sum(1 for k in bodies if k[0] == 'large')
    seen, skipped = {}, collections.Counter()
    taken = {o['address'] for o in leaves.OBJECTS}
    for rec in shapes['records']:
        i = rec['model']
        key = ('large', i) if i < large else ('small', i - large)
        model = bodies[key]
        if model['type'] != shapes['models'][i]['type'] or len(model['body']) != rec['end'] - rec['start']:
            raise ValueError('model pairing %d' % i)
        code = node.read(rec['start'], rec['end'] - rec['start'])
        for d in model['descriptors']:
            va = rec['start'] + d['offset'] + 4 + struct.unpack_from('<i', code, d['offset'])[0]
            if va in taken:
                skipped['registered by the leaf-list records'] += 1
                continue
            row = seen.setdefault(va, dict(address=hex(va), body=d['body'], relocs=d['relocs'], kinds=d['kinds'],
                                           symbols=sorted(set(d['symbols'])), visitors=[], models=[]))
            if row['body'] != d['body'] or row['relocs'] != d['relocs']:
                raise ValueError('two model descriptors for %#x' % va)
            row['visitors'].append(hex(rec['start']))
            row['models'].append('%s:%d %s' % (key[0], key[1], model['type']))
    blob, rows = b'', []
    for va in sorted(seen):
        r = seen.pop(va)
        rows.append(dict(address=r['address'], size=40, source_offset=len(blob), source_body_sha256=digest(r['body']),
                         target_body_sha256=digest(node.read(va, 40)), model_relocation_offsets=r['relocs'],
                         model_relocation_kinds=r['kinds'], model_symbols=r['symbols'],
                         visitors=sorted(set(r['visitors'])), models=sorted(set(r['models'])),
                         relocations=[dict(offset=o - va, width=8, kind=8, addend=node.relative[o])
                                      for o in range(va, va + 40, 8) if o in node.relative]))
        blob += r['body']
    (HERE / 'descriptors.bin').write_bytes(blob)
    (HERE / 'descriptors.json').write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob), skipped=skipped,
                                                           records=rows), indent=1, sort_keys=True) + NL)
    print('model descriptors for', len(rows), '#115 descriptors,', len(blob), 'B; skipped', dict(skipped))


def references(node, wanted):
    text = node.elf.get_section_by_name('.text')
    base, body = text['sh_addr'], node.read(text['sh_addr'], text['sh_size'])
    wins = leaves.windows()
    starts = [w[0] for w in wins]
    refs = collections.defaultdict(list)
    for m in re.finditer(rb'[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', body):
        i = m.start() + 3
        dest = base + i + 4 + struct.unpack_from('<i', body, i)[0]
        if dest in wanted:
            at = base + m.start()
            k = bisect.bisect_right(starts, at) - 1
            w = wins[k] if k >= 0 and wins[k][0] <= at < wins[k][1] else None
            refs[dest].append((w and w[3], w and w[4], w and w[2], at))
    data = collections.defaultdict(list)
    for o, t, a in node.rela:
        if a in wanted:
            data[a].append(o)
    return refs, data


LOCUS = 0x6473ff8
LOCUS_SITE = 0x3b83024
LOCUS_CODE = 'node115-abci-locus-3b82f10'
LOCUS_DATA = 'node115-abci-locus-6473ff8'


def check_locus_sites(live, historical):
    """Reconcile every site against the independent scan retained in copies.json."""
    if len(live) != 154 or len(historical) != 154:
        raise ValueError('locus reference count')
    changed = []
    for (component, dep, name, site), old in zip(live, historical, strict=True):
        if (component, dep) != ('abci', None) or not name or hex(site) != old['site']:
            raise ValueError('locus site or live owner')
        if old['window'] is None:
            if (old['component'], old['dependency']) != (None, None):
                raise ValueError('locus prior owner')
            changed.append((site, name))
        elif (old['component'], old['dependency']) != ('abci', None):
            raise ValueError('locus historical owner')
    if changed != [(LOCUS_SITE, LOCUS_CODE)]:
        raise ValueError('locus visitor successor')


def locus_registration(kind, name, pointer, address, length, node):
    path = 'research/' + kind + '-windows/abci-locus-enum-map.json'
    index = json.loads((ROOT / ('research/' + kind + '-windows.json')).read_text())
    if index['shards'].count(path) != 1:
        raise ValueError('missing locus shard')
    field = 'windows' if kind == 'byte' else 'data_windows'
    w, = (r for r in json.loads((ROOT / path).read_text())[field] if r['id'] == name)
    bounds = (w['start'], w['end'] - w['start']) if kind == 'byte' else (w['address'], w['size'])
    packet = 'research/work-items/RE-009-node115-abci-locus-enum-map/records.json'
    if kind == 'byte' and w['evidence'] != packet:
        # A later packet filled the relocation fields. Go back to the row of the Locus packet;
        # every replacement above it is compared with node #115.
        sys.path.insert(0, str(ROOT / 'tests'))
        from replaced_rows import packet_rows
        w, = packet_rows(ROOT, [w], packet.split('/')[2])
    raw = (ROOT / packet).read_bytes()
    if (bounds != (address, length) or (w['target'], w['component'], w.get('dependency')) != ('node115', 'abci', None)
            or w['target_body_sha256'] != digest(node.read(address, length))
            or w['evidence'] != packet or index['evidence_sha256'].get(packet) != digest(raw)
            or w['relocations'] != dict(path=packet, pointer=pointer)):
        raise ValueError('locus window ' + name)
    records = json.loads(raw)
    if records['target_sha256'] != SHA:
        raise ValueError('locus target digest')
    return records[pointer[0]][pointer[1]]['relocations']


def check_locus_descriptor(node, live, data):
    copies = json.loads((HERE / 'copies.json').read_text())
    prev, = (r for r in copies['records'] if r['address'] == hex(LOCUS))
    check_locus_sites(live, prev['code_references'])
    code = locus_registration('byte', LOCUS_CODE, ['records', 0, 'relocations'], 0x3b82f10, 534, node)
    table = locus_registration('data', LOCUS_DATA, ['tables', 2, 'relocations'], LOCUS, 40, node)
    insn = node.read(LOCUS_SITE, 7)
    pc32 = dict(offset=LOCUS_SITE + 3 - 0x3b82f10, width=4, kind=2, addend=-4)
    if (insn[:3] != b'\x48\x8d\x05' or LOCUS_SITE + 7 + struct.unpack_from('<i', insn, 3)[0] != LOCUS
            or code.count(pc32) != 1):
        raise ValueError('locus RIP-relative reference')
    pairs = [(24, 0x14199b0), (32, 0x14196d0)]
    relas = [dict(offset=o, kind=8, width=8, addend=a) for o, a in pairs]
    if (data or table != relas or prev['relocations'] != relas
            or any(node.relative.get(LOCUS + offset) != addr for offset, addr in pairs)):
        raise ValueError('locus table references')
    print('0x3b83024', insn.hex(), '-> 0x6473ff8', LOCUS_CODE, '154/154 abci references, already covered by', LOCUS_DATA)
    return sorted({(r['component'], r['dependency']) for r in prev['code_references']}, key=str)


def verify(write=False):
    node = leaves.Node()
    doc = json.loads((HERE / 'descriptors.json').read_text())
    blob = (HERE / 'descriptors.bin').read_bytes()
    if digest(blob) != doc['probe_sha256']:
        raise ValueError('descriptors.bin digest')
    text = node.elf.get_section_by_name('.text')
    lo, hi = text['sh_addr'], text['sh_addr'] + text['sh_size']
    wanted = {int(r['address'], 16) for r in doc['records']}
    refs, data = references(node, wanted)
    outcome = collections.Counter()
    for r in doc['records']:
        va = int(r['address'], 16)
        body, target = blob[r['source_offset']:r['source_offset'] + 40], node.read(va, 40)
        if digest(target) != r['target_body_sha256'] or node.section(va).name != '.data.rel.ro':
            raise ValueError('target ' + r['address'])
        words = {o - va: (t, a) for o, t, a in node.rela if va <= o < va + 40}
        layout = sorted(words) == r['model_relocation_offsets'] and all(t == 8 and lo <= a < hi for t, a in words.values())
        if {x['offset']: x['addend'] for x in r['relocations']} != {k: v[1] for k, v in words.items()}:
            raise ValueError('relocations ' + r['address'])
        owners = sorted({(c, d) for c, d, _, _ in refs[va]}, key=str)
        if va == LOCUS:
            # Reproduce the original selection even on --objects/--register.
            # The Locus packet already registers this shared descriptor.
            owners = check_locus_descriptor(node, refs[va], data[va])
        abci = owners == [('abci', None)]
        equal = body == target
        fresh = json.loads(json.dumps(dict(code_references=len(refs[va]), owners=owners, data_references=[hex(o) for o in data[va]],
                                           raw_equal=equal, layout_equal=layout, abci_only=abci), sort_keys=True))
        if not write and any(r.get(k) != v for k, v in fresh.items()):
            raise ValueError('stored result differs for ' + r['address'])
        r.update(fresh)
        state = 'kept' if equal and layout and abci else 'dropped'
        outcome[(state, equal, layout, abci)] += 1
        print(r['address'], 'raw_equal', equal, 'layout', layout, 'refs', len(refs[va]), 'owners', owners,
              'data refs', len(data[va]), state)
    for k, v in sorted(outcome.items(), key=str):
        print('outcome (state, raw_equal, layout_equal, abci_only):', k, v)
    kept = [r for r in doc['records'] if r['raw_equal'] and r['layout_equal'] and r['abci_only']]
    print(len(kept), 'of', len(doc['records']), 'descriptors kept,', 40 * len(kept), 'B')
    if write:
        (HERE / 'descriptors.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + NL)
    return doc, kept



def register():
    doc, kept = verify()
    out = []
    for i, r in enumerate(doc['records']):
        if r not in kept:
            continue
        va = int(r['address'], 16)
        out.append(dict(
            id='node115-abci-root-descriptor-%x' % va, target='node115', component='abci',
            label='&dyn Visit item descriptor of the state-root visitors %s (%#x)' % (', '.join(r['visitors'][:3]) + (', ...' if len(r['visitors']) > 3 else ''), va),
            section='.data.rel.ro', address=va, size=40, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/descriptors.bin', encoding='binary', offset=r['source_offset'], length=40,
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 object of the RE-002-node115-elf-root-shapes model (build.sh): the vtable the paired root_N body names at the same code offset; relocation addends from #115 .rela.dyn',
            boundary_basis='one 40-byte .data.rel.ro input section in the model; the #115 visitor names the same address at the same code offset; RELATIVE words at the model relocation offsets only',
            evidence=REL + '/descriptors.json',
            relocations=dict(path=REL + '/descriptors.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=out), separators=(',', ':'), sort_keys=True) + NL)
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text())
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('descriptors.bin', 'descriptors.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print('registered', len(out), 'data windows', 40 * len(out), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--register', action='store_true')
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--objects', type=Path)
    args = parser.parse_args()
    if args.objects:
        objects(args.objects.resolve())
        return verify(write=True)
    if args.register:
        return register()
    verify()


if __name__ == '__main__':
    main()
