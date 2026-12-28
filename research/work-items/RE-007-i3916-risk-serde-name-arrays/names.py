'''Compare the serde name arrays (FIELDS / VARIANTS: &'static [&'static str]) that risk code of node #115 owns with the arrays rustc emits for the same names.

  names.py --scan          list .data.rel.ro arrays of (pointer, length) pairs to identifier texts whose element
                           count every referencing function loads next to the array address, and whose referencing
                           untagged referencing functions are all registered risk code windows
                           (dependency-tagged generic referrers allowed)
  names.py --build DIR     write a probe crate returning &[names] for each distinct array, build it (rustc 1.95.0)
  names.py --objects DIR   read the probe arrays out of the object files (probe.bin, records.json)
  names.py --verify        check every record against #115 (default)
  names.py --register      write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, collections, glob, hashlib, io, json, os, re, struct, subprocess, sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-007-i3916-risk-serde-name-arrays'
SHARD = 'research/data-windows/fp-risk-serde-name-arrays.json'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NAME = re.compile(rb'[A-Za-z_][A-Za-z0-9_]*')
NL = chr(10)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def counts(image, start, end, address):
    '''Immediates in 1..63 moved into a register within six instructions of each RIP-relative lea of address.'''
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    body = bytes(image.data[image.offset(start):image.offset(start) + end - start])
    ins = list(md.disasm(body, start))
    found = set()
    for i, x in enumerate(ins):
        if x.mnemonic != 'lea' or 'rip' not in x.op_str or x.address + x.size + x.disp != address:
            continue
        for y in ins[max(0, i - 6):i + 7]:
            ops = y.op_str.split(', ')
            if y.mnemonic == 'mov' and len(ops) == 2 and '[' not in ops[0]:
                try:
                    v = int(ops[1], 0)
                except ValueError:
                    continue
                if 0 < v < 64:
                    found.add(v)
    return found


def scan():
    sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
    import ownership
    image, fdes, rows = ownership.graph(4)
    extent = dict(fdes)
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
    taken = []
    registry = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    for path in [None] + [p for p in registry['shards'] if p != SHARD]:
        doc = registry if path is None else json.loads((ROOT / path).read_text(encoding="utf-8"))
        for w in doc.get('data_windows', []):
            if w.get('target') == 'node115':
                taken.append((w['address'], w['address'] + w['size']))
    base, _, size = image.sections['.data.rel.ro']

    def name(va):
        t = image.relative.get(va)
        n = struct.unpack_from('<Q', image.data, image.offset(va) + 8)[0]
        if t is None or va + 8 in image.relative or not 0 < n < 64 or not image.within(t, '.rodata'):
            return None
        text = bytes(image.data[image.offset(t):image.offset(t) + n])
        return (text.decode(), t) if NAME.fullmatch(text) else None

    out, skipped = [], collections.Counter()
    for a in sorted(refs):
        if not base <= a < base + size or name(a) is None:
            continue
        run = []
        while name(a + 16 * len(run)) is not None and not (run and a + 16 * len(run) in refs):
            run.append(name(a + 16 * len(run)))
        windows = [code.get(f) for f in sorted(refs[a])]
        if not all(windows) or {w[1] for w in windows if not w[2]} != {'risk'}:
            skipped['a referencing function is not an untagged risk window'] += 1
            continue
        common = set.intersection(*[counts(image, f, extent[f], a) for f in sorted(refs[a])])
        fits = sorted(v for v in common if v <= len(run))
        if not fits:
            skipped['no element count common to all referencing functions'] += 1
            continue
        n = fits[-1]
        if any(lo < a + 16 * n and a < hi for lo, hi in taken):
            skipped['overlaps a registered data window'] += 1
            continue
        body = bytes(image.data[image.offset(a):image.offset(a) + 16 * n])
        out.append(dict(address=hex(a), count=n, names=[x[0] for x in run[:n]],
                        name_addresses=[hex(x[1]) for x in run[:n]], run=len(run), functions=[hex(f) for f in sorted(refs[a])],
                        function_windows=[w[0] for w in windows], target_body_sha256=digest(body)))
    (HERE / 'target.json').write_text(json.dumps(dict(target_sha256=SHA, records=out), indent=1) + NL, encoding="utf-8")
    for r in out:
        print(r['address'], r['count'], 'of run', r['run'], r['names'], 'referenced by', ' '.join(r['functions']))
    print(len(out), 'name arrays referenced only by risk code windows;', len({tuple(r['names']) for r in out}),
          'distinct;', 16 * sum(r['count'] for r in out), 'B; skipped', dict(sorted(skipped.items())))


def build(directory):
    arrays = sorted({tuple(r['names']) for r in json.loads((HERE / 'target.json').read_text(encoding="utf-8"))['records']})
    (directory / 'src').mkdir(parents=True, exist_ok=False)
    (directory / 'Cargo.toml').write_text(NL.join(['[package]', 'name = "risk_name_arrays"', 'version = "0.1.0"',
                                                   'edition = "2021"', '', '[lib]', 'path = "src/lib.rs"', '']), encoding="utf-8")
    q = chr(39)
    src = ''.join(chr(35) + '[inline(never)] pub fn a%d() -> &%sstatic [&%sstatic str] { &[%s] }' % (
        i, q, q, ', '.join(json.dumps(x) for x in names)) + NL for i, names in enumerate(arrays))
    (directory / 'src/lib.rs').write_text(src, encoding="utf-8")
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline'], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob('target/release/deps/risk_name_arrays-*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != bytes([127]) + b'ELF':
            continue
        elf = ELFFile(io.BytesIO(data))
        symtab = elf.get_section_by_name('.symtab')
        for rela in elf.iter_sections():
            if rela['sh_type'] != 'SHT_RELA':
                continue
            target = elf.get_section(rela['sh_info'])
            n = target['sh_size'] // 16
            if not target.name.startswith('.data.rel.ro') or n == 0 or target['sh_size'] != 16 * n:
                continue
            relocs = sorted(rela.iter_relocations(), key=lambda r: r['r_offset'])
            if [r['r_offset'] for r in relocs] != [16 * i for i in range(n)] or any(r['r_info_type'] != 1 for r in relocs):
                continue
            body = target.data()
            names = []
            for i, r in enumerate(relocs):
                sym = symtab.get_symbol(r['r_info_sym'])
                ln = struct.unpack('<Q', body[16 * i + 8:16 * i + 16])[0]
                names.append(elf.get_section(sym['st_shndx']).data()[sym['st_value'] + r['r_addend']:][:ln].decode())
            found[tuple(names)] = body
    return found


def objects(directory):
    target = json.loads((HERE / 'target.json').read_text(encoding="utf-8"))['records']
    found = probe_records(directory)
    blob, keys = b'', {}
    for key in sorted(found):
        keys[key] = len(blob)
        blob += found[key]
    rows = []
    for r in target:
        key = tuple(r['names'])
        if key not in found:
            raise ValueError('probe lacks ' + repr(key))
        rows.append(dict(r, source_offset=keys[key], source_body_sha256=digest(found[key]),
                         relocations=[dict(offset=16 * i, width=8, kind=8, addend=int(t, 16))
                                      for i, t in enumerate(r['name_addresses'])]))
    (HERE / 'probe.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob), probe_records=len(found),
                                                       records=rows), indent=1) + NL, encoding="utf-8")
    print('probe name arrays', len(found), 'for', len(rows), '#115 records')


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
    doc = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    blob = (HERE / 'probe.bin').read_bytes()
    if digest(blob) != doc['probe_sha256']:
        raise ValueError('probe.bin digest')
    equal = 0
    for r in doc['records']:
        va, n = int(r['address'], 16), r['count']
        body, target = blob[r['source_offset']:r['source_offset'] + 16 * n], node.read(va, 16 * n)
        if digest(target) != r['target_body_sha256'] or len(r['names']) != n:
            raise ValueError('record ' + r['address'])
        for i, (text, t) in enumerate(zip(r['names'], r['name_addresses'])):
            if node.relative.get(va + 16 * i) != int(t, 16) or node.relative.get(va + 16 * i + 8) is not None:
                raise ValueError('slot %s+%d' % (r['address'], 16 * i))
            if node.read(int(t, 16), len(text)) != text.encode() or target[16 * i:16 * i + 8] != bytes(8):
                raise ValueError('name %s+%d' % (r['address'], 16 * i))
        equal += body == target
        print(r['address'], 16 * n, 'B raw_equal', body == target, r['names'])
    total = 16 * sum(r['count'] for r in doc['records'])
    print(equal, 'of', len(doc['records']), 'arrays raw-equal,', total, 'B')
    if equal != len(doc['records']):
        raise ValueError('an array differs')


def taken():
    reg = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    out = [(w['address'], w['address'] + w['size'], w['id']) for w in reg['data_windows']]
    for shard in reg['shards']:
        if shard != SHARD:
            doc = json.loads((ROOT / shard).read_text(encoding="utf-8"))
            out += [(w['address'], w['address'] + w['size'], w['id']) for w in doc.get('data_windows', [])]
    return out


def register():
    doc = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    windows = []
    held, skipped = taken(), []
    for i, r in enumerate(doc['records']):
        va, size = int(r['address'], 16), 16 * r['count']
        hit = [w for lo, hi, w in held if lo < va + size and va < hi]
        if hit:
            skipped.append((r['address'], hit))
            continue
        n = r['count']
        windows.append(dict(
            id='node115-risk-serde-names-%x' % va, target='node115', component='risk',
            label='serde name array [%s] (%d names, %#x)' % (', '.join(r['names'][:4]) + (', ...' if n > 4 else ''), n, va),
            section='.data.rel.ro', address=va, size=16 * n, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=16 * n,
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 probe: the promoted constant of a &[name, ...] expression; name addends from #115 .rela.dyn',
            boundary_basis='array of %d (pointer, length) pairs; the element count is the immediate every referencing function loads with the address' % n,
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(',', ':')) + NL, encoding="utf-8")
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL, encoding="utf-8")
    for a, hit in skipped:
        print(a, 'skipped: already registered by', ','.join(hit))
    print('registered', len(windows), 'data windows', sum(w['size'] for w in windows), 'B')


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
