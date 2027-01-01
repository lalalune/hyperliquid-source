'''Compare the five LazyLock<BTreeSet<[u8; 20]>> statics of l1/src/chain_ext.rs in node #115 .data (issue 3914)
with the statics rustc 1.95.0 emits for the same declaration.

  statics.py --scan          read the five 32-byte statics, their initializer addends and the code that loads them
  statics.py --build DIR     write and build the probe crate (copied to probe-src/)
  statics.py --objects DIR   read the probe statics out of the object file (probe.bin, records.json)
  statics.py --verify        check every record against #115 (default)
  statics.py --controls      negative control
  statics.py --register      write the data-window shard and pin the evidence
The capture is read as data and never run.
'''
import argparse, hashlib, io, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-001-i3914-l1-shared-lazy-statics'
SHARD = 'research/data-windows/fp-l1-shared-lazy-statics.json'
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIRST, COUNT, SIZE = 0x64fdb30, 5, 32
NAMES = ['SET2', 'SET1', 'SET3', 'TAG3_EXTENDED', 'GATED_TAG3']
NL = chr(10)
RIP = re.compile(r'rip ([+-]) (0x[0-9a-f]+|[0-9]+)')


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError('target digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = [s for s in self.elf.iter_sections() if s['sh_addr']]
        self.relative = {r['r_offset']: r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()
                         if r['r_info_type'] == 8}

    def section_of(self, va):
        for s in self.sections:
            if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']:
                return s
        raise ValueError('unmapped ' + hex(va))

    def read(self, va, size):
        s = self.section_of(va)
        o = s['sh_offset'] + va - s['sh_addr']
        return self.data[o:o + size]


def code_windows():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    return {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}


def readers(node, windows, lo, hi):
    import capstone
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text = node.elf.get_section_by_name('.text')
    base, off = text['sh_addr'], text['sh_offset']
    found = {}
    for start, w in sorted(windows.items()):
        if not base <= start < base + text['sh_size']:
            continue
        body = node.data[off + start - base:off + w['end'] - base]
        for address, size, name, operands in engine.disasm_lite(body, start):
            m = RIP.search(operands)
            if m:
                d = int(m[2], 0)
                t = address + size + (d if m[1] == '+' else -d)
                if lo <= t < hi:
                    found.setdefault((t - lo) // SIZE, set()).add(start)
    return found


def scan():
    node = Node()
    windows = code_windows()
    if node.section_of(FIRST).name != '.data':
        raise ValueError('not .data')
    use = readers(node, windows, FIRST, FIRST + COUNT * SIZE)
    out = []
    for i in range(COUNT):
        va = FIRST + i * SIZE
        body = node.read(va, SIZE)
        slots = sorted(a - va for a in node.relative if va <= a < va + SIZE)
        init = node.relative.get(va)
        w = windows.get(init)
        if slots != [0] or w is None or body[:8] != bytes(8):
            raise ValueError('static ' + hex(va))
        refs = sorted(use.get(i, ()))
        out.append(dict(address=hex(va), name=NAMES[i], initializer=hex(init), initializer_window=w['id'],
                        initializer_component=w['component'], readers=[hex(r) for r in refs],
                        reader_components=[windows[r]['component'] for r in refs],
                        target_body_sha256=digest(body)))
        print(hex(va), SIZE, 'B init', hex(init), w['component'], w['id'], 'readers',
              ' '.join('%s:%s' % (hex(r), windows[r]['component']) for r in refs), 'body', body.hex())
    (HERE / 'target.json').write_text(json.dumps(dict(target_sha256=SHA, records=out), indent=1, sort_keys=True) + NL)
    print(len(out), 'statics', COUNT * SIZE, 'B')


def source():
    lines = ['//! Probe: the five chain_ext.rs address-set statics of node #115 (issue 3914).',
             'use std::collections::BTreeSet;', 'use std::sync::LazyLock;', '', 'pub type Address = [u8; 20];', '']
    for i, name in enumerate(NAMES):
        low = name.lower()
        lines += [chr(35) + '[inline(never)]', 'fn init_%s() -> BTreeSet<Address> {' % low,
                  '    BTreeSet::from([[%d; 20]])' % (i + 1), '}', '',
                  chr(35) + '[no_mangle]',
                  'pub static %s: LazyLock<BTreeSet<Address>> = LazyLock::new(init_%s);' % (name, low), '']
    return NL.join(lines)


def build(directory):
    (directory / 'src').mkdir(parents=True, exist_ok=False)
    (directory / 'Cargo.toml').write_text(NL.join(['[package]', 'name = "l1_shared_lazy_statics"', 'version = "0.1.0"',
                                                   'edition = "2021"', '', '[lib]', 'path = "src/lib.rs"', '',
                                                   '[profile.release]', 'opt-level = 3', 'codegen-units = 1', '']))
    (directory / 'src/lib.rs').write_text(source())
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline'], cwd=directory, env=env, check=True)
    dest = HERE / 'probe-src'
    shutil.rmtree(dest, ignore_errors=True)
    (dest / 'src').mkdir(parents=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs'):
        shutil.copy(directory / name, dest / name)


def probe_statics(directory):
    found = {}
    for path in sorted(directory.glob('target/release/deps/l1_shared_lazy_statics-*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != bytes([0x7f]) + b'ELF':
            continue
        elf = ELFFile(io.BytesIO(data))
        symtab = elf.get_section_by_name('.symtab')
        for rela in elf.iter_sections():
            if rela['sh_type'] != 'SHT_RELA':
                continue
            sec = elf.get_section(rela['sh_info'])
            name = sec.name.split('.')[-1]
            if not sec.name.startswith('.data.') or name not in NAMES:
                continue
            relocs = [(r['r_offset'], r['r_info_type'], symtab.get_symbol(r['r_info_sym']).name, r['r_addend'])
                      for r in rela.iter_relocations()]
            found[name] = dict(section=sec.name, body=sec.data(), relocations=relocs, size=sec['sh_size'],
                               align=sec['sh_addralign'])
    return found


def objects(directory):
    target = json.loads((HERE / 'target.json').read_text())['records']
    found = probe_statics(directory)
    blob, rows = b'', []
    for r in target:
        p = found[r['name']]
        want = 'init_' + r['name'].lower()
        rel = p['relocations']
        if p['size'] != SIZE or len(rel) != 1 or rel[0][:2] != (0, 1) or want not in rel[0][2] or rel[0][3] != 0:
            raise ValueError('probe static ' + r['name'] + ' ' + repr(rel))
        rows.append(dict(r, probe_section=p['section'], probe_align=p['align'], probe_relocation=rel[0][2],
                         source_offset=len(blob), source_body_sha256=digest(p['body']),
                         relocations=[dict(offset=0, width=8, kind=8, addend=int(r['initializer'], 16))]))
        blob += p['body']
    (HERE / 'probe.bin').write_bytes(blob)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob), records=rows),
                                                  indent=1, sort_keys=True) + NL)
    print('probe statics', len(found), 'for', len(rows), '#115 records')


def verify():
    node = Node()
    windows = code_windows()
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'probe.bin').read_bytes()
    if digest(blob) != doc['probe_sha256']:
        raise ValueError('probe.bin digest')
    equal = 0
    for r in doc['records']:
        va, init = int(r['address'], 16), int(r['initializer'], 16)
        body, target = blob[r['source_offset']:r['source_offset'] + SIZE], node.read(va, SIZE)
        slots = sorted(a - va for a in node.relative if va <= a < va + SIZE)
        if slots != [0] or node.relative[va] != init or digest(target) != r['target_body_sha256']:
            raise ValueError('slot ' + r['address'])
        w = windows.get(init)
        if w is None or w['id'] != r['initializer_window'] or w['component'] != 'l1-shared':
            raise ValueError('initializer ' + r['address'])
        if body[:8] != bytes(8) or r['probe_align'] != 8:
            raise ValueError('probe ' + r['address'])
        equal += body == target
        print(r['address'], SIZE, 'B raw_equal', body == target, r['name'], 'init', r['initializer'], w['id'])
    print(equal, 'of', len(doc['records']), 'statics raw-equal,', SIZE * len(doc['records']), 'B')
    return equal


def controls():
    node = Node()
    doc = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'probe.bin').read_bytes()
    rejected = 0
    for r in doc['records']:
        body = bytearray(blob[r['source_offset']:r['source_offset'] + SIZE])
        body[24] ^= 1
        rejected += bytes(body) != node.read(int(r['address'], 16), SIZE)
    print('control: Once state byte flipped,', rejected, 'of', len(doc['records']), 'rejected')
    return rejected


def register():
    doc = json.loads((HERE / 'records.json').read_text())
    windows = []
    for i, r in enumerate(doc['records']):
        va = int(r['address'], 16)
        windows.append(dict(
            id='node115-l1-shared-lazy-static-%x' % va, target='node115', component='l1-shared',
            label='chain_ext.rs LazyLock<BTreeSet<[u8; 20]>> static, initializer %s (%#x)' % (r['initializer'], va),
            section='.data', address=va, size=SIZE, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=SIZE,
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 probe: static LazyLock<BTreeSet<[u8; 20]>> = LazyLock::new(fn); initializer addend from #115 .rela.dyn',
            boundary_basis='32-byte LazyLock object (RELATIVE fn pointer, 16 zero bytes of the value union, Once state); the probe emits it as a complete input section',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(',', ':'), sort_keys=True) + NL)
    path = ROOT / 'research/data-windows.json'
    reg = json.loads(path.read_text())
    if SHARD not in reg['shards']:
        reg['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        reg['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print('registered', len(windows), 'data windows', SIZE * len(windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--scan', action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--objects', type=Path)
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--controls', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    if args.controls:
        return controls()
    if args.register:
        return register()
    verify()


if __name__ == '__main__':
    main()
