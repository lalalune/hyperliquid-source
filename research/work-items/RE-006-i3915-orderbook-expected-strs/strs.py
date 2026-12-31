'''Compare the 16-byte &str constants of serde invalid-length messages ("struct X with N elements") that only
orderbook code windows of node #115 refer to with the constants rustc emits for the same text.

  strs.py --scan          list the .data.rel.ro &str constants whose text is a serde length message and whose
                          referencing functions are all registered orderbook code windows (target.json)
  strs.py --build DIR     write a probe crate returning &"text" for each distinct text, build it (rustc 1.95.0)
  strs.py --objects DIR   read the probe constants out of the object files (probe.bin, records.json)
  strs.py --verify        check every record against #115 (default)
  strs.py --register      write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, collections, glob, hashlib, io, json, os, re, struct, subprocess, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-006-i3915-orderbook-expected-strs'
SHARD = 'research/data-windows/fp-orderbook-expected-strs.json'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT = re.compile(r'^(struct|tuple struct|struct variant|tuple variant) (\S+) with (\d+) elements?$')
NL = chr(10)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scan():
    sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
    import ownership
    image, _, rows = ownership.graph(4)
    refs = collections.defaultdict(set)
    for start, _, _, data_refs, _ in rows:
        for a in data_refs:
            refs[a].add(start)
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    code = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            code.setdefault(w['start'], (w['id'], w['component'], w.get('dependency')))
    # Objects registered by an earlier scan follow their code windows when those move to one other owner.
    before = {r['address'] for r in json.loads((HERE / 'target.json').read_text())['records']}
    taken = {}
    for path in sorted((ROOT / 'research/data-windows').glob('*.json')):
        if path.relative_to(ROOT).as_posix() == SHARD:
            continue
        for w in json.loads(path.read_text()).get('data_windows', []):
            if w.get('target') == 'node115':
                for x in range(w['address'], w['address'] + w['size']):
                    taken[x] = w['id']
    base, _, size = image.sections['.data.rel.ro']
    out, withdrawn = [], []
    for a in sorted(refs):
        if not base <= a < base + size or a not in image.relative or a + 8 in image.relative:
            continue
        n = struct.unpack_from('<Q', image.data, image.offset(a) + 8)[0]
        if not 0 < n < 200:
            continue
        t = image.relative[a]
        text = image.data[image.offset(t):image.offset(t) + n].decode(errors='replace')
        if not TEXT.match(text):
            continue
        windows = [code.get(f) for f in sorted(refs[a])]
        if not all(windows):
            continue
        owners = {(w[1], w[2]) for w in windows}
        if {w[1] for w in windows} != {'orderbook'} and not (hex(a) in before and len(owners) == 1):
            continue
        if any(x in taken for x in range(a, a + 16)):
            withdrawn.append(dict(address=hex(a), text=text, registered_by=taken.get(a) or taken[next(x for x in range(a, a + 16) if x in taken)]))
            continue
        body = image.data[image.offset(a):image.offset(a) + 16]
        rec = dict(address=hex(a), text=text, text_address=hex(t), functions=[hex(f) for f in sorted(refs[a])],
                   function_windows=[w[0] for w in windows], target_body_sha256=digest(body))
        (component, dependency), = owners if len(owners) == 1 else ((('orderbook', None),))
        if component != 'orderbook':
            rec.update(component=component, dependency=dependency)
        out.append(rec)
    (HERE / 'target.json').write_text(json.dumps(dict(target_sha256=SHA, records=out), indent=1, sort_keys=True) + NL)
    (HERE / 'withdrawn.json').write_text(json.dumps(dict(note='qualify but another data window already covers the extent; not registered here', records=withdrawn), indent=1, sort_keys=True) + NL)
    print(len(withdrawn), 'qualifying objects already covered by another data window (withdrawn.json)')
    for r in out:
        print(r['address'], repr(r['text']), 'referenced by', ' '.join(r['functions']))
    print(sum('component' in r for r in out), 'earlier objects follow their code windows to another owner')
    print(len(out), '&str constants with a serde length message, referenced only by orderbook code windows or kept;',
          len({r['text'] for r in out}), 'distinct texts')


def build(directory):
    texts = sorted({r['text'] for r in json.loads((HERE / 'target.json').read_text())['records']})
    (directory / 'src').mkdir(parents=True, exist_ok=False)
    (directory / 'Cargo.toml').write_text(NL.join(['[package]', 'name = "ob_expected_strs"', 'version = "0.1.0"',
                                                   'edition = "2021"', '', '[lib]', 'path = "src/lib.rs"', '']))
    q = chr(39)
    src = ''.join(chr(35) + '[inline(never)] pub fn e%d() -> &%sstatic &%sstatic str { &%s }' % (i, q, q, json.dumps(t, sort_keys=True)) + NL
                  for i, t in enumerate(texts))
    (directory / 'src/lib.rs').write_text(src)
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline'], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob('target/release/deps/ob_expected_strs-*.rcgu.o')):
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
            n = struct.unpack('<Q', body[8:16])[0]
            text = elf.get_section(sym['st_shndx']).data()[sym['st_value'] + relocs[0]['r_addend']:][:n]
            found[text.decode()] = body
    return found


def objects(directory):
    target = json.loads((HERE / 'target.json').read_text())['records']
    found = probe_records(directory)
    blob, keys = b'', {}
    for key in sorted(found):
        keys[key] = len(blob)
        blob += found[key]
    rows = []
    for r in target:
        if r['text'] not in found:
            raise ValueError('probe lacks ' + repr(r['text']))
        rows.append(dict(r, source_offset=keys[r['text']], source_body_sha256=digest(found[r['text']]),
                         relocations=[dict(offset=0, width=8, kind=8, addend=int(r['text_address'], 16))]))
    (HERE / 'probe.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob), probe_records=len(found),
                                                       records=rows), indent=1, sort_keys=True) + NL)
    print('probe &str constants', len(found), 'for', len(rows), '#115 records')


class Node:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if digest(self.data) != SHA:
            raise ValueError('target digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        self.relative = {r['r_offset']: r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()
                         if r['r_info_type'] == 8}

    def read(self, va, size):
        for s in self.sections:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                o = s['sh_offset'] + va - s['sh_addr']
                return self.data[o:o + size]
        raise ValueError('unmapped ' + hex(va))


def verify():
    node = Node()
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'probe.bin').read_bytes()
    if digest(blob) != doc['probe_sha256']:
        raise ValueError('probe.bin digest')
    equal = 0
    for r in doc['records']:
        va, name = int(r['address'], 16), int(r['text_address'], 16)
        body, target = blob[r['source_offset']:r['source_offset'] + 16], node.read(va, 16)
        if node.relative.get(va) != name or node.relative.get(va + 8) is not None:
            raise ValueError('slot ' + r['address'])
        if node.read(name, len(r['text'])) != r['text'].encode():
            raise ValueError('text ' + r['address'])
        if body[:8] != bytes(8) or target[:8] != bytes(8) or digest(target) != r['target_body_sha256']:
            raise ValueError('record ' + r['address'])
        equal += body == target
        print(r['address'], 16, 'B raw_equal', body == target, repr(r['text']))
    print(equal, 'of', len(doc['records']), 'records raw-equal,', 16 * len(doc['records']), 'B')
    if equal != len(doc['records']):
        raise ValueError('a record differs')


def register():
    doc = json.loads((HERE / 'records.json').read_text())
    windows = []
    for i, r in enumerate(doc['records']):
        va = int(r['address'], 16)
        windows.append(dict(
            id='node115-ob-expected-str-%x' % va, target='node115', component=r.get('component', 'orderbook'),
            label='&str %s, serde invalid-length message (%#x)' % (json.dumps(r['text'], sort_keys=True), va),
            section='.data.rel.ro', address=va, size=16, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=16,
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 probe: the promoted constant of a &"text" expression; text addend from #115 .rela.dyn',
            boundary_basis='16-byte &str object (RELATIVE word to the text, length); the probe emits it as a complete input section',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', i, 'relocations'])))
        if r.get('dependency'):
            windows[-1]['dependency'] = r['dependency']
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(',', ':'), sort_keys=True) + NL)
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text())
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print('registered', len(windows), 'data windows', 16 * len(windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--scan', action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--objects', type=Path)
    mode.add_argument('--register', action='store_true')
    mode.add_argument('--verify', action='store_true')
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
