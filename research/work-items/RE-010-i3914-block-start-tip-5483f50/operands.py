"""RE-001 #3914. Check all twelve data references of each block-start writer."""
import csv
import hashlib
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/block_start_115.rs', '../../../src/l1-shared/src/block_start.rs'})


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
B = runpy.run_path(str(HERE/'verify.py'))
A = runpy.run_path(str(HERE.parent/'RE-010-node115-begin-block-identity/verify.py'))
FNS = A['FUNCTIONS'] | B['FUNCTIONS']
Elf, compare, require = B['Elf'], B['compare'], B['require']


def stage(d):
    source = d/'probe'
    shutil.copytree(HERE/'probe',source, ignore=shutil.ignore_patterns('target'))
    cargo = source/'Cargo.toml'
    cargo.write_text(cargo.read_text().replace('../../../../src/', str(ROOT/'src')+'/'))
    base = source/'base/src/lib.rs'
    text = base.read_text()
    start = text.index("impl Decision<'_>")
    end = text.index('#[inline(always)]\nfn observer', start)
    piece = text[start:end].replace('            record(observer,', '                    record(observer,')
    base.with_name('bucket_guard.rs').write_text('\n'*105+piece)
    base.write_text(text[:start]+'include!("bucket_guard.rs");\n'+text[end:])
    main = source/'src/main.rs'
    text = main.read_text()
    start = text.index('/// `simulate_panic.rs`')
    end = text.index('#[inline(never)]\nfn work_item', start)
    main.with_name('simulate_panic.rs').write_text('\n'*4+text[start:end])
    main.write_text(text[:start]+'include!("simulate_panic.rs");\n'+text[end:])
    return source


def build(folder):
    src = stage(folder)
    # Input path, line and column are probe constraints, separate from the
    # original source layouts in verify.py. No compiled byte is edited.
    subprocess.run(B['CARGO']+['--target-dir', str(folder/'target')]+B['LINK']+
                   ['--remap-path-prefix=src/simulate_panic.rs=l1/src/simulate_panic.rs'],
                   cwd=src, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return Elf((folder/'target/release/begin_block_probe').read_bytes(), True)


def destination(start, body, offset):
    return start+offset+4+struct.unpack_from('<i', body, offset)[0]


def vtable(node, t, probe, p, methods):
    require(node.read(t, 24) == probe.read(p, 24) == struct.pack('<QQQ', 0, 8, 8), 'vtable prefix')
    require(t not in node.got and p not in probe.got, 'null drop')
    targets = []
    for offset, part in ((24, 'vtable.shim'), (32, 'call_once_force')):
        a, b = node.got[t+offset], probe.got[p+offset]
        require(any(part in n for n in probe.names[b]), 'method')
        rows = probe.rows(b)
        result = compare(probe.body(b), node.body(a), rows)
        require(node.size[a] == probe.size[b] == 75 and result['relocation_qualified'], 'method body')
        info = [part, result['non_relocation_bytes'], len(rows), hashlib.sha256(probe.body(b)).hexdigest()]
        require(methods.setdefault(a, info) == info, 'method reuse')
        targets.append(hex(a))
    return ','.join(targets)


def replay():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == B['SHA'], 'node digest')
    node = Elf(data, False)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        probe = build(Path(tmp)/'first')
        again = build(Path(tmp)/'second')
    require(probe.table('.text') == again.table('.text'), 'rebuild drift')
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as f:
        history = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(f, delimiter='\t')}
    refs = ['start\toffset\tclass\taddress\tcontent']
    methods = {}
    print('node #115', B['SHA'])
    for name, (start, end, part) in FNS.items():
        va, = [v for v, names in probe.names.items() if any(part in n and 'closure' not in n for n in names)]
        want, body, rows = node.body(start), probe.body(va), probe.rows(va)
        result = compare(body, want, rows)
        require(len(want) == len(body) == end-start and result['relocation_qualified'], name)
        count = 0
        for r in rows:
            off = r['offset']
            t = destination(start, want, off)
            p = destination(va, body, off)
            kind, loc = B['check'](node, t, probe, p, off)
            if kind == 'location':
                require(probe.location(p) == node.location(t), 'source location')
                value = ':'.join(map(str, loc))
            elif kind == 'bytes':
                value = B['DESTINATIONS'][t][1].hex()
            elif kind == 'vtable':
                value = vtable(node, t, probe, p, methods)
            else:
                continue
            refs.append(f'{start:#x}\t{off}\t{kind}\t{t:#x}\t{value}')
            count += 1
        require(count == history[start] == 12, 'inventory')
        print(hex(start), len(want), 'bytes', sum(a == b for a, b in zip(want, body, strict=True)), 'raw',
              result['non_relocation_bytes'], 'fixed',
              len(rows), 'fields', count, 'data', hashlib.sha256(body).hexdigest())
    require(len(methods) == 4, 'vtable targets')
    for a, info in sorted(methods.items()):
        print(hex(a), *info)
    return '\n'.join(refs)+'\n'


if __name__ == '__main__':
    check_manifest()
    require(replay() == (HERE/'operands.tsv').read_text(), 'data records')
