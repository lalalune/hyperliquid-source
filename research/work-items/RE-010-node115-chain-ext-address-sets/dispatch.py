"""RE-001 #3914. Link the selector to its actual three four-key BTreeSet constructors."""
import csv
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/chain_selectors.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
A = runpy.run_path(str(HERE/'verify.py'))
B = runpy.run_path(str(HERE.parent/'RE-010-i3914-block-start-tip-5483f50/verify.py'))
import x86_115 as x

Elf, compare, require = B['Elf'], B['compare'], B['require']
STATIC = {'SANDBOX': 0x64fdb50, 'MAINNET': 0x64fdb30, 'TESTNET': 0x64fdb70}
SELECT = 0x46f3fc0
DISPATCH = """
use sets::{Address, set1, set2, set3};
use std::collections::BTreeSet;
use std::sync::LazyLock;
static SANDBOX: LazyLock<BTreeSet<Address>> = LazyLock::new(set1);
static MAINNET: LazyLock<BTreeSet<Address>> = LazyLock::new(set2);
static TESTNET: LazyLock<BTreeSet<Address>> = LazyLock::new(set3);

#[repr(u8)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

#[inline(never)]
pub fn chain_config(tag: Chain) -> &'static BTreeSet<Address> {
    match tag {
        Chain::Local =>     panic!("invalid chain"),
        Chain::Sandbox => &SANDBOX,
        Chain::Testnet => &TESTNET,
        Chain::Mainnet => &MAINNET,
    }
}

fn main() { std::hint::black_box(chain_config as *const ()); }
"""


def build(d):
    d.mkdir()
    # The Location at 0x6493830 is an input constraint.
    line, = [i for i, text in enumerate(DISPATCH.splitlines()) if 'invalid chain' in text]
    (d/'chain_ext.rs').write_text('\n'*(108-line)+DISPATCH)
    source = (HERE/'probe/src/main.rs').read_text().split('fn main() {')[0]
    (d/'sets.rs').write_text(source)
    common = ['rustc', '+1.95.0', '--edition=2021', '-Coverflow-checks=yes', '-Ccodegen-units=16']
    subprocess.run(common+['-Copt-level=2', '--crate-type=rlib', 'sets.rs'], cwd=d, check=True)
    subprocess.run(common+['-Copt-level=3', '--remap-path-prefix=chain_ext.rs=l1/src/chain_ext.rs',
                           '--extern', 'sets=libsets.rlib', 'chain_ext.rs', '-Clink-arg=-Wl,--emit-relocs'],
                   cwd=d, check=True)
    return Elf((d/'chain_ext').read_bytes(), True)


def symbol(probe, part):
    va, = [a for a, names in probe.names.items() if any(part in n for n in names)]
    return va


def replay():
    image = x.load_image(x.BINARY, A['SHA'])
    rel = image.relative()
    print('node #115', A['SHA'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        p = build(Path(tmp)/'first')
        q = build(Path(tmp)/'second')
    require(p.data == q.data, 'ELF drift')
    print('probe ELF', hashlib.sha256(p.data).hexdigest())

    def read(addr, size):
        pos = image.offset(addr)
        return image.blob[pos:pos+size]

    def compare_function(t, va):
        size = image.exact_fde(t)[1]-t
        rows = p.rows(va)
        result = compare(p.body(va), read(t, size), rows)
        require(p.size[va] == size and result['relocation_qualified'], f'function {t:#x}')
        print(hex(t), size, 'bytes', result['raw_equal_bytes'], 'raw',
              result['non_relocation_bytes'], 'fixed', len(rows), 'fields')
        return rows

    statics = {}
    syms = A['symbols'](p.data, p.secs)
    for (name, t, end, keys), (key, base) in zip(A['WINDOWS'], STATIC.items(), strict=True):
        addr = symbol(p, 'chain_ext7'+key)
        va = symbol(p, 'sets4'+name)
        require(p.size[addr] == 32 and p.read(addr, 32) == read(base, 32) ==
                bytes(24)+struct.pack('<Q', 3), 'static data')
        require(rel[base] == t and p.got[addr] == va, 'initializer')
        require(len(compare_function(t, va)) == 13, 'initializer fields')
        A['check'](p.body(va), va, p.data, p.secs, name, keys, syms)
        A['check'](read(t, end-t), t, image.blob, image.sections, name, keys)
        statics[base] = addr, key
    va = symbol(p, 'chain_ext12chain_config')
    fields = compare_function(SELECT, va)
    require(len(fields) == 19, 'selector fields')
    table = ['offset\tnode\tprobe\tvalue']
    for field in fields:
        off = field['offset']
        a = A['dest'](read(SELECT, 240), SELECT, off)
        b = A['dest'](p.body(va), va, off)
        if a in (0x64df6b8, 0x64df9f0):
            name = 'panicking9panic' if a == 0x64df6b8 else '4Once4call'
            require(field['type'] == 9 and any(name in n for n in p.names[p.got[b]]), 'import')
            compare_function(rel[a], p.got[b])
            continue
        require(field['type'] == 2, 'data field kind')
        if a == 0x7d92d4:
            cases = [a+d-SELECT for d in struct.unpack('<4i', read(a, 16))]
            require(cases == [b+d-va for d in struct.unpack('<4i', p.read(b, 16))] ==
                    [94, 25, 71, 48], 'jump table')
            label = 'arms '+','.join(map(str, cases))
        elif a == 0x7de6a6:
            require(read(a, 13) == p.read(b, 13) == b'invalid chain', 'message')
            label = 'invalid chain'
        elif a in (0x6493830, 0x64936a8):
            size, line, col = struct.unpack('<QII', read(a+8, 16))
            loc = read(rel[a], size).decode(), line, col
            require(loc == p.location(b), 'location')
            label = ':'.join(map(str, loc))
        elif a == 0x6493680:
            require(read(a, 24) == p.read(b, 24) == struct.pack('<QQQ', 0, 8, 8)
                    and a not in rel and b not in p.got, 'vtable prefix')
            for delta in (24, 32):
                compare_function(rel[a+delta], p.got[b+delta])
            label = 'Once vtable'
        else:
            delta = 0 if a in statics else 24
            addr, key = statics[a-delta]
            require(b == addr+delta, 'static identity')
            label = key+'+'+str(delta)
        table.append(f'{off}\t{a:#x}\t{b:#x}\t{label}')
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as f:
        row, = [r for r in csv.DictReader(f, delimiter='\t') if int(r['start'], 16) == SELECT]
    require(len(table)-1 == int(row['not_recorded']) == 17, 'inventory')
    return '\n'.join(table)+'\n'


if __name__ == '__main__':
    check_manifest()
    require(replay() == (HERE/'dispatch.tsv').read_text(), 'operands')
