'''Foundation serde Expected strings: 16-byte &str objects in .data.rel.ro of node #115, compared with rustc output.

  strs.py --select        choose the objects (data closure refs, registry, owner type table) and write target.json
  strs.py --build DIR     write a probe crate with one static &str per object text, build it with Rust 1.95.0
  strs.py --objects DIR   pull the 16-byte .data.rel.ro statics out of the probe objects; write probe.bin, records.json
  strs.py --verify        check every record against #115 (slot, length, text, boundary) and compare it with the probe
  strs.py --register      write the data-window shard and pin probe.bin and records.json
'''
import argparse, bisect, collections, csv, importlib.util, io, json, os, re, struct, subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-001-node115-foundation-expected-str-objects'
SHARD = 'research/data-windows/foundation-expected-str-objects.json'
_spec = importlib.util.spec_from_file_location('loc', ROOT / 'research/work-items/RE-001-node115-foundation-base-src-locations/locations.py')
loc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(loc)
NL = chr(10)
LEA = re.compile(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]')
KIND = re.compile(r'(?:tuple struct|struct variant|tuple variant|unit variant|newtype struct|newtype variant|struct|enum|tuple) (\w+)')
BASIS = ('file', 'reviewed', 'path', 'proved')


def lea_sites(node):
    '''RIP-relative lea targets in .text (byte pattern) and the sites that load them.'''
    ta, tb = node.section('.text')
    text = node.read(ta, tb - ta)
    sites = collections.defaultdict(list)
    for m in LEA.finditer(text):
        o = m.start()
        sites[ta + o + 7 + struct.unpack('<i', text[o + 3:o + 7])[0]].append(ta + o)
    return sites


def element(node, va):
    if va not in node.relative or va + 8 in node.relative:
        return None
    length = struct.unpack('<Q', node.read(va + 8, 8))[0]
    if not 0 < length < 200:
        return None
    text = node.read(node.relative[va], length)
    return text.decode() if all(32 <= c < 127 for c in text) else None


def boundary(node, sites, va, values=None):
    '''The object ends at va+16 when another object is referenced there (code lea or RELATIVE word).'''
    nxt = va + 16
    return nxt in sites or nxt in (values if values is not None else set(node.relative.values()))


def select():
    node = loc.Node()
    sites = lea_sites(node)
    values = set(node.relative.values())
    refs = [r for r in csv.DictReader(open(ROOT / 'research/work-items/RE-001-node115-foundation-data-closure/refs.tsv'), delimiter='\t')
            if r['kind'] == 'str slice array']
    owners = {}
    for line in list(open(ROOT / 'research/work-items/RE-001-node115-function-owners/type-owners.tsv'))[1:]:
        f = line.rstrip(NL).split('\t')
        owners[f[0]] = (f[1], f[2])
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    wins = []
    for p in ['research/byte-windows.json'] + reg['shards']:
        for w in json.loads((ROOT / p).read_text()).get('windows', []):
            if w.get('target') == 'node115':
                wins.append((w['start'], w['end'], w.get('component')))
    wins.sort()
    starts = [w[0] for w in wins]
    rows, skipped = [], collections.Counter()
    for r in refs:
        va = int(r['target'], 16)
        text = element(node, va)
        m = KIND.match(text or '')
        if not text or not m or not text.endswith(' elements') or not boundary(node, sites, va, values):
            skipped['not one typed Expected string'] += 1
            continue
        comps = set()
        for s in sites[va]:
            i = bisect.bisect_right(starts, s) - 1
            if i >= 0 and wins[i][0] <= s < wins[i][1]:
                comps.add(wins[i][2])
        owner = owners.get(m.group(1), ('', ''))
        if comps != {'foundation'}:
            skipped['consumers not all foundation'] += 1
        elif owner[0] != 'component:foundation' or owner[1] not in BASIS:
            skipped['type owner not foundation by file/reviewed/path/proved'] += 1
        else:
            rows.append(dict(address=hex(va), text=text, type=m.group(1), type_basis=owner[1], name_address=hex(node.relative[va]),
                             lea_sites=len(sites[va]), target_body_sha256=loc.digest(node.read(va, 16))))
    (HERE / 'target.json').write_text(json.dumps(dict(target_sha256=loc.SHA, records=rows, skipped=dict(sorted(skipped.items()))), indent=1, sort_keys=True) + NL)
    for r in rows:
        print(r['address'], r['type'], r['type_basis'], r['lea_sites'], repr(r['text']))
    print(len(rows), 'selected of', len(refs), 'str slice array targets;', dict(sorted(skipped.items())))


def build(directory):
    rows = json.loads((HERE / 'target.json').read_text())['records']
    texts = sorted({r['text'] for r in rows})
    (directory / 'src').mkdir(parents=True, exist_ok=False)
    (directory / 'Cargo.toml').write_text(NL.join(['[package]', 'name = "base"', 'version = "0.1.0"', 'edition = "2021"', '']))
    used = chr(35) + '[used] '
    body = ''.join(used + 'pub static S%d: &str = %s;' % (i, json.dumps(t, sort_keys=True)) + NL for i, t in enumerate(texts))
    (directory / 'src/lib.rs').write_text(body)
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline'], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob('target/release/deps/base-*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != bytes([127]) + b'ELF':
            continue
        elf = ELFFile(io.BytesIO(data))
        symtab = elf.get_section_by_name('.symtab')
        for rela in elf.iter_sections():
            if rela['sh_type'] != 'SHT_RELA':
                continue
            target = elf.get_section(rela['sh_info'])
            if not target.name.startswith('.data.rel.ro') or target['sh_size'] != 16:
                continue
            relocs = list(rela.iter_relocations())
            if len(relocs) != 1 or relocs[0]['r_offset'] != 0 or relocs[0]['r_info_type'] != 1:
                continue
            sym = symtab.get_symbol(relocs[0]['r_info_sym'])
            body = target.data()
            length = struct.unpack('<Q', body[8:16])[0]
            name = elf.get_section(sym['st_shndx']).data()[sym['st_value'] + relocs[0]['r_addend']:][:length]
            found[name.decode()] = body
    return found


def objects(directory):
    target = json.loads((HERE / 'target.json').read_text())['records']
    found = probe_records(directory)
    blob, keys, rows = b'', {}, []
    for key in sorted(found):
        keys[key] = len(blob)
        blob += found[key]
    for r in target:
        if r['text'] not in found:
            raise ValueError('probe lacks ' + repr(r['text']))
        rows.append(dict(r, source_offset=keys[r['text']], source_body_sha256=loc.digest(found[r['text']]),
                         relocations=[dict(offset=0, width=8, kind=8, addend=int(r['name_address'], 16))]))
    (HERE / 'probe.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=loc.SHA, probe_sha256=loc.digest(blob),
                                                       probe_records=len(found), records=rows), indent=1, sort_keys=True) + NL)
    print('probe &str statics', len(found), 'for', len(rows), '#115 records')


def verify():
    node = loc.Node()
    sites = lea_sites(node)
    values = set(node.relative.values())
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'probe.bin').read_bytes()
    if loc.digest(blob) != doc['probe_sha256']:
        raise ValueError('probe.bin digest')
    equal = 0
    for r in doc['records']:
        va = int(r['address'], 16)
        body, target = blob[r['source_offset']:r['source_offset'] + 16], node.read(va, 16)
        if element(node, va) != r['text'] or node.relative[va] != int(r['name_address'], 16):
            raise ValueError('object ' + r['address'])
        if not sites.get(va) or not boundary(node, sites, va, values):
            raise ValueError('boundary ' + r['address'])
        if body[:8] != bytes(8) or target[:8] != bytes(8) or loc.digest(target) != r['target_body_sha256']:
            raise ValueError('record ' + r['address'])
        equal += body == target
        print(r['address'], 16, 'B raw_equal', body == target, len(sites[va]), 'lea sites', repr(r['text']))
    print(equal, 'of', len(doc['records']), 'records raw-equal,', 16 * len(doc['records']), 'B')


def register():
    doc = json.loads((HERE / 'records.json').read_text())
    windows = []
    for i, r in enumerate(doc['records']):
        va = int(r['address'], 16)
        windows.append(dict(
            id=f'node115-foundation-expected-str-{va:x}', target='node115', component='foundation',
            label='serde Expected &str %s (%s, %#x)' % (json.dumps(r['text'], sort_keys=True), r['type'], va),
            section='.data.rel.ro', address=va, size=16, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=16,
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 probe: static &str with the same text; name addend from #115 .rela.dyn',
            boundary_basis='16-byte &str object (RELATIVE word to the text, length); code loads its start with lea and the next 16 bytes are another referenced object',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(',', ':'), sort_keys=True) + NL)
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text())
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        reg['evidence_sha256'][REL + '/' + name] = loc.digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print('registered', len(windows), 'data windows', 16 * len(windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--select', action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--objects', type=Path)
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--register', action='store_true')
    a = parser.parse_args()
    if a.select:
        return select()
    if a.build:
        return build(a.build.resolve())
    if a.objects:
        return objects(a.objects.resolve())
    if a.register:
        return register()
    verify()


if __name__ == '__main__':
    main()
