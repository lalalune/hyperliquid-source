'''Compare the u64 leaf descriptor and the two static one-leaf lists of the abci state-root visitors of node #115
with the objects rustc emits for the root-visitor model of RE-002-node115-elf-root-shapes.

  leaves.py --scan          list every reference to the three objects: RIP-relative lea/mov in .text and .rela.dyn
                            words; each code reference must lie in an untagged abci code window (target.json)
  leaves.py --build DIR     build the model with RE-002-node115-elf-root-shapes/build.sh (rustc 1.95.0)
  leaves.py --objects DIR   read the descriptor and both lists out of DIR/large (DIR/small is only reported) (probe.bin, records.json)
  leaves.py --verify        check every record against #115 (default)
  leaves.py --register      write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, bisect, hashlib, io, json, re, struct, subprocess, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-009-node115-abci-root-leaf-lists'
MODEL = ROOT / 'research/work-items/RE-002-node115-elf-root-shapes'
SHARD = 'research/data-windows/fp-abci-root-leaf-lists.json'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NL = chr(10)
VTABLE, ONE, ZERO = 0x648e1f0, 0x648e5d8, 0x648e5e8
LEAVES = {0x18: (0x14199b0, 'visit'), 0x20: (0x14196d0, 'children')}
OBJECTS = [
    dict(address=VTABLE, size=40, name='vtable', label='u64 leaf descriptor of the state-root visitors (drop none, size 8, align 8, visit, children)'),
    dict(address=ONE, size=16, name='one', value=1, label='static one-leaf list [&1u64 as &dyn Visit] (present option tail)'),
    dict(address=ZERO, size=16, name='zero', value=0, label='static one-leaf list [&0u64 as &dyn Visit] (absent option tail)'),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.data) != SHA:
            raise ValueError('target digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        self.rela = [(r['r_offset'], r['r_info_type'], r['r_addend'])
                     for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()]
        self.relative = {o: a for o, t, a in self.rela if t == 8}

    def section(self, va):
        for s in self.sections:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                return s
        raise ValueError('unmapped ' + hex(va))

    def read(self, va, size):
        s = self.section(va)
        o = s['sh_offset'] + va - s['sh_addr']
        return self.data[o:o + size]


def windows():
    rows = []
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        for w in json.loads(path.read_text()).get('windows', []):
            if w.get('target') == 'node115':
                rows.append((int(str(w['start']), 0), int(str(w['end']), 0), w['id'], w['component'], w.get('dependency')))
    rows.sort()
    return rows


def scan():
    node = Node()
    text = node.elf.get_section_by_name('.text')
    base, body = text['sh_addr'], node.read(text['sh_addr'], text['sh_size'])
    wins = windows()
    starts = [w[0] for w in wins]
    wanted = {o['address'] for o in OBJECTS}
    code = {a: [] for a in wanted}
    for m in re.finditer(rb'[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', body):
        i = m.start() + 3
        dest = base + i + 4 + struct.unpack_from('<i', body, i)[0]
        if dest in wanted:
            at = base + m.start()
            k = bisect.bisect_right(starts, at) - 1
            w = wins[k] if k >= 0 and wins[k][0] <= at < wins[k][1] else None
            code[dest].append(dict(site=hex(at), window=w and w[2], component=w and w[3], dependency=w and w[4]))
    data = {a: [hex(o) for o, t, ad in node.rela if ad == a] for a in wanted}
    records, bad = [], 0
    for obj in OBJECTS:
        a = obj['address']
        refs = code[a]
        owners = sorted({(r['component'], r['dependency']) for r in refs}, key=str)
        bad += owners != [('abci', None)]
        records.append(dict(address=hex(a), size=obj['size'], code_references=len(refs),
                            windows=sorted({r['window'] for r in refs if r['window']}), owners=owners,
                            data_references=data[a], sites=refs))
        print(hex(a), obj['name'], 'code refs', len(refs), 'in', len(records[-1]['windows']), 'windows, owners', owners,
              '; .rela.dyn words naming it', data[a])
    (HERE / 'target.json').write_text(json.dumps(dict(target_sha256=SHA, records=records), indent=1) + NL)
    print('objects with a referrer outside untagged abci windows:', bad)
    if bad:
        raise ValueError('owner rule fails')


def build(directory):
    subprocess.run(['rustc', '+1.95.0', '--version'], check=True)
    subprocess.run(['bash', str(MODEL / 'build.sh'), str(directory)], check=True)


def model_objects(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symtab = elf.get_section_by_name('.symtab')
    relas = {}
    for rela in elf.iter_sections():
        if rela['sh_type'] == 'SHT_RELA':
            relas[rela['sh_info']] = sorted(((r['r_offset'], r['r_info_type'], symtab.get_symbol(r['r_info_sym']), r['r_addend'])
                                             for r in rela.iter_relocations()), key=lambda r: r[0])
    vt = []
    for idx, rs in relas.items():
        sec = elf.get_section(idx)
        names = [r[2].name for r in rs]
        if (sec.name.startswith('.data.rel.ro') and sec['sh_size'] == 40 and [r[0] for r in rs] == [0x18, 0x20]
                and 'u64$u20$as$u20$root..Visit$GT$5visit' in names[0] and 'u64$u20$as$u20$root..Visit$GT$8children' in names[1]):
            vt.append(idx)
    if len(vt) != 1:
        raise ValueError('u64 descriptor sections: %d' % len(vt))
    lists = {}
    for idx, rs in relas.items():
        sec = elf.get_section(idx)
        if not sec.name.startswith('.data.rel.ro') or sec['sh_size'] != 16 or [r[0] for r in rs] != [0, 8]:
            continue
        first, second = rs
        if second[2]['st_shndx'] != vt[0] or second[3] != 0 or second[2]['st_value'] != 0:
            continue
        pool = elf.get_section(first[2]['st_shndx'])
        if not pool.name.startswith('.rodata.cst8'):
            continue
        value = struct.unpack_from('<Q', pool.data(), first[2]['st_value'] + first[3])[0]
        lists.setdefault(value, []).append(sec.data())
    if sorted(lists) != [0, 1] or any(len(v) != 1 for v in lists.values()):
        raise ValueError('one-leaf lists: %r' % {k: len(v) for k, v in lists.items()})
    return dict(vtable=elf.get_section(vt[0]).data(), one=lists[1][0], zero=lists[0][0])


def objects(directory):
    found = {}
    for kind in ('large', 'small'):
        paths = sorted((directory / kind / 'objects').glob('*.rcgu.o'))
        if len(paths) != 1:
            raise ValueError(kind + ' objects')
        try:
            found[kind] = model_objects(paths[0])
            print(kind, {k: (len(v), digest(v)[:16]) for k, v in found[kind].items()})
        except ValueError as e:
            print(kind, 'build: no record (%s)' % e)
    if 'large' not in found:
        raise ValueError('large build lacks the objects')
    node = Node()
    blob, rows = b'', []
    for obj in OBJECTS:
        body = found['large'][obj['name']]
        va = obj['address']
        relocs = [dict(offset=o - va, width=8, kind=8, addend=node.relative[o])
                  for o in range(va, va + obj['size'], 8) if o in node.relative]
        rows.append(dict(address=hex(va), size=obj['size'], name=obj['name'], label=obj['label'],
                         target_body_sha256=digest(node.read(va, obj['size'])), source_offset=len(blob),
                         source_body_sha256=digest(body), relocations=relocs))
        blob += body
    (HERE / 'probe.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob), records=rows), indent=1) + NL)
    print('probe objects', len(rows), len(blob), 'B')


def verify():
    node = Node()
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'probe.bin').read_bytes()
    if digest(blob) != doc['probe_sha256']:
        raise ValueError('probe.bin digest')
    wins = {w[0]: w for w in windows()}
    equal = 0
    for obj, r in zip(OBJECTS, doc['records']):
        va, n = obj['address'], obj['size']
        if r['address'] != hex(va) or r['size'] != n or node.section(va).name != '.data.rel.ro':
            raise ValueError('record ' + hex(va))
        body, target = blob[r['source_offset']:r['source_offset'] + n], node.read(va, n)
        if digest(target) != r['target_body_sha256']:
            raise ValueError('target digest ' + hex(va))
        if any(va <= o < va + n and t != 8 for o, t, _ in node.rela):
            raise ValueError('non-RELATIVE relocation in ' + hex(va))
        slots = {o - va: node.relative[o] for o in range(va, va + n, 8) if o in node.relative}
        if {x['offset']: x['addend'] for x in r['relocations']} != slots:
            raise ValueError('relocations ' + hex(va))
        if obj['name'] == 'vtable':
            if sorted(slots) != sorted(LEAVES):
                raise ValueError('descriptor slots')
            for off, (leaf, what) in LEAVES.items():
                w = wins.get(slots[off])
                if slots[off] != leaf or not w or w[3] != 'abci':
                    raise ValueError('leaf ' + what)
                print('  slot +%#x -> %#x (%s, window %s)' % (off, leaf, what, w[2]))
        else:
            if sorted(slots) != [0, 8] or slots[8] != VTABLE:
                raise ValueError('list slots ' + hex(va))
            if struct.unpack('<Q', node.read(slots[0], 8))[0] != obj['value'] or node.section(slots[0]).name != '.rodata':
                raise ValueError('leaf value ' + hex(va))
            print('  slot +0x0 -> %#x (.rodata u64 %d), slot +0x8 -> %#x' % (slots[0], obj['value'], VTABLE))
        same = body == target
        equal += same
        print(hex(va), n, 'B raw_equal', same, obj['name'])
    print(equal, 'of', len(OBJECTS), 'objects raw-equal,', sum(o['size'] for o in OBJECTS), 'B')
    if equal != len(OBJECTS):
        raise ValueError('an object differs')


def register():
    doc = json.loads((HERE / 'records.json').read_text())
    out = []
    for i, r in enumerate(doc['records']):
        va = int(r['address'], 16)
        if 8 * len(r['relocations']) >= r['size']:
            print('not registered (no byte outside relocation words):', r['address'], r['name'])
            continue
        out.append(dict(
            id='node115-abci-root-leaf-%s-%x' % (r['name'], va), target='node115', component='abci',
            label='%s (%#x)' % (r['label'], va), section='.data.rel.ro', address=va, size=r['size'],
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=r['size'],
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 object of the RE-002-node115-elf-root-shapes model (build.sh, large-payload build); relocation addends from #115 .rela.dyn',
            boundary_basis='rustc emits the object as one .data.rel.ro input section of this size; every #115 relocation word in it is RELATIVE and checked',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=out), separators=(',', ':')) + NL)
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text())
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL)
    print('registered', len(out), 'data windows', sum(w['size'] for w in out), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    for flag in ('--scan', '--register', '--verify'):
        mode.add_argument(flag, action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--objects', type=Path)
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    if args.register:
        return register()
    verify()


if __name__ == '__main__':
    main()
