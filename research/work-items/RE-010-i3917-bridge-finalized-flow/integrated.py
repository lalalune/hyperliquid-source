"""Check the tracker bodies and missing-epoch cleanup in one linked #115 comparison."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from cleanup import (HERE, ROOT, OUTER, FREE, RESUME, Image, check_frame, destination, digest,
                     inspect, metadata, pc_rela, prepare, reject, relocs, require, resume, v, validate)


def compose_map(path):
    """Use the Foundation insertion model with the existing map and entry types."""
    entry = (HERE.parent/'RE-001-node115-l1map-payload-inserts/entry.rs').read_text()
    base = path.read_text()
    start = base.index('    pub fn insert(&mut self, key:')
    end = base.index('    /// Node #115', start)
    insert = entry[entry.index('    pub fn insert(&mut self, key:'):entry.index('    #[inline]\n    fn demote')]
    base = base[:start] + insert + base[end:]
    start = base.index('    pub fn get_mut(&mut self)')
    end = base.index('    #[inline(always)]', start)
    row = entry[entry.index('    fn row_mut'):entry.index('    fn insert(&mut self, value')]
    access = entry[entry.index('    pub fn get_mut(&mut self)'):entry.index('\n}\n\nimpl<K: Ord, V> L1Map')]
    base = base[:start] + row + access + '\n' + base[end:]
    start = base.index('    #[inline(always)]\n    pub fn insert_entry')
    end = base.index("\n}\n\nimpl<'a, K: Ord, V> Entry", start)
    signature = entry[entry.index('    fn insert_entry'):entry.index('        #[cfg(all')]
    body = entry[entry.index('            let (ring, tree)'):entry.index('        #[cfg(control)]')]
    path.write_text(base[:start] + signature.replace('fn insert_entry', 'pub fn insert_entry') + body + base[end:])


def build(directory):
    prepare(directory)
    compose_map(directory/"base.rs")
    tags = directory/'src/tags.rs'
    text = tags.read_text()
    require(text.count('E0([u64; 11])') == 1, 'layout control')
    tags.write_text(text.replace('E0([u64; 11])', 'E0([u128; 6])'))
    subprocess.run(['rustc', '+1.95.0', '--crate-type=rlib', '--crate-name=base', '--edition=2024',
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes', 'base.rs'],
                   cwd=directory, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '-Clink-arg=-Wl,--emit-relocs'], cwd=directory, check=True)
    return (directory/'target/release/node115_error_drop').read_bytes()


def counterpart(target, previous):
    # Keep the previous packet's constraints except for the explicit changes below.
    if target == FREE:
        return '_rjem_sdallocx'
    if target == 0x6468b38:
        return 'src/main.rs:300:14'
    if target == 0x36d18e0:
        return ('_ZN4core3ptr107drop_in_place$LT$node115_error_drop..Votes$LT$base..Digest$C$'
                'node115_error_drop..NoVoter$C$$LP$$RP$$GT$$GT$')
    if 'signature_pair_probe' not in previous:
        return previous
    name = previous.replace('20signature_pair_probe', '18node115_error_drop')
    if 'signature_pair_probe' in name:
        start = len('_ZN4core3ptr')
        end = name.index('drop_in_place')
        count = int(name[start:end]) - 2*name.count('signature_pair_probe')
        name = name[:start]+str(count)+name[end:].replace('signature_pair_probe', 'node115_error_drop')
    return name


INSERTS = {
    0x3cdf6b0: [0x3dc54a0, 0x3911120, 0x4552770, 0x388cc70, 0x64dfb50, 0x370a420,
                0x454ab30, 0x7c624d, 0x647dc88, 0x64df770, RESUME],
    0x3ce23d0: [0x3dcc110, 0x39094e0, 0x4555910, 0x38924f0, 0x64dfb50, 0x3705e20,
                0x454d370, 0x7c624d, 0x647dc88, 0x64df770, RESUME],
}
INSERT_SITES = {
    0x368b9d0: [0x368c0fe, 0x368c187],
    0x368c5b0: [0x368ce2a, 0x368ced5],
    0x368d380: [0x368dd7b, 0x368ddba],
}


def insert_calls(node, probe, text, syms, mapping):
    from cleanup import DIS
    calls = []
    for va, sites in INSERT_SITES.items():
        at, = [a for a, (s, _) in probe.symbols.items() if s == f'a{va:x}']
        x = node.read(va, node.frames[va]['end']-va)
        y = probe.read(at, probe.symbols[at][1])
        left = [(i.address, int(i.op_str, 16)) for i in DIS.disasm(x, va)
                if i.mnemonic == 'call' and i.op_str.startswith('0x') and int(i.op_str, 16) in INSERTS]
        right = []
        for i in DIS.disasm(y, at):
            if i.mnemonic == 'call' and i.op_str.startswith('0x'):
                pc = int(i.op_str, 16)
                if 'L1Map$LT$K$C$V$GT$6insert' in probe.symbols.get(pc, ('',))[0]:
                    right.append((i.address, pc))
        require([p for p, _ in left] == sites, 'insert call sites')
        for (p, t), (q, a) in zip(left, right, strict=True):
            require(mapping.setdefault(t, a) == a, 'insert split')
            add = pc_rela(text, syms, q+1, a-q-5, 4)
            calls.append(dict(node=p, target=t, probe=q, destination=a, addend=add))
    return calls


def insert_body(node, probe, original, elf, text, syms, mapping, va, offset):
    at = mapping[va]
    symbol, size = probe.symbols[at]
    left, starts = metadata(node, va, size)
    right, other = metadata(probe, at, size)
    check_frame(left, right)
    require(starts == other, 'insert boundaries')
    x, y = node.read(va, size), probe.read(at, size)
    positions = sorted(k-at for k in text if at <= k < at+size)
    roles = ['SpecFromIter', 'dying_next', 'binary_search_by', 'FromIterator', 'memcmp',
             'insert_entry', 'insert_mut', 'bounds', 'location', 'expect_failed', '_Unwind_Resume']
    fields = []
    for off, t, role in zip(positions, INSERTS[va], roles, strict=True):
        require(destination(x, va, off) == t, 'insert destination')
        a = destination(y, at, off)
        require(mapping.setdefault(t, a) == a, 'split helper')
        k, add, idx = text[at+off]
        name = syms.get_symbol(idx).name
        row = dict(offset=off, width=4, kind=k, addend=add, symbol=name, target_va=t, probe_va=a)
        if t == RESUME:
            require((k, add, name) == (4, -4, role), 'unwind')
            resume(original, node.read, t)
            resume(elf, probe.read, a)
        elif t in (0x64dfb50, 0x64df770):
            require(k == 9 and add == -4 and role in name
                    and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 41, a) == name
                    and node.dynamic[t] == ('memcmp' if role == 'memcmp' else '0x1680bd0'), 'GOT')
        elif role == 'bounds':
            pc_rela(text, syms, at+off, a-at-off-4, 2)
            require(node.read(t, 20) == probe.read(a, 20) == b'Out of bounds access', 'message')
        elif role == 'location':
            pc_rela(text, syms, at+off, a-at-off-4, 2)
            require(v.meaning(node.data, node.sections, node.dynamic, None, 2, t)
                    == 'base/src/l1_map/entry.rs:64:17' and
                    v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 2, a)
                    == 'base.rs:163:17', 'location')
        else:
            pc_rela(text, syms, at+off, a-at-off-4, 4)
            require(role in probe.symbols[a][0], 'insert helper')
            row.update(helper=probe.symbols[a][0], node_size=node.frames[t]['end']-t,
                       probe_size=probe.symbols[a][1])
        fields.append(row)
    result = validate(y, x, at, va, fields)
    for i in range(size):
        bad = bytearray(y)
        bad[i] ^= 1
        reject(validate, bad, x, at, va, fields)
    for i in range(len(fields)):
        reject(validate, y, x, at, va, fields[:i]+fields[i+1:])
    reject(validate, y[:-1], x, at, va, fields)
    return y, dict(node=left, probe=right, symbol=symbol, target_sha256=digest(x), linked_sha256=digest(y),
                   offset=offset, relocations=fields, comparison=result)



def examine(node, data):
    blob, report = inspect(node, data)
    probe = Image(data, False)
    original, elf = ELFFile(io.BytesIO(node.data)), ELFFile(io.BytesIO(data))
    text, syms = relocs(elf, 'text')
    mapping = {OUTER: report['records'][0]['probe']['start']}
    for va in (0x368acd0, 0x368b9d0, 0x368e2e0):
        at, = [a for a, (s, _) in probe.symbols.items() if s == f'a{va:x}']
        size = probe.symbols[at][1]
        left, starts = metadata(node, va, size)
        right, other = metadata(probe, at, size)
        check_frame(left, right)
        require(starts == other, 'instruction boundaries')
        x, y = node.read(va, size), probe.read(at, size)
        fields = []
        positions = sorted(k-at for k in text if at <= k < at+size)
        for off, row in zip(positions, v.FUNCTIONS[va][3], strict=True):
            expected, kind, address, meaning, previous = row
            t = destination(x, va, off)
            a = destination(y, at, off)
            require(off == expected and t == int(address, 16), 'field position or destination')
            require(v.meaning(node.data, node.sections, node.dynamic, None, kind, t) == meaning,
                    'node reference')
            name = v.meaning(data, probe.sections, probe.dynamic, probe.symbols, kind, a)
            require(name == counterpart(t, previous), 'probe reference '+name)
            require(mapping.setdefault(t, a) == a, 'inconsistent destination')
            k, add, idx = text[at+off]
            symbol = syms.get_symbol(idx).name
            if kind == 41:
                require((k, add, symbol) == (9, -4, name), 'GOT reference')
            elif t == RESUME:
                require((k, add, symbol) == (4, -4, '_Unwind_Resume'), 'resume')
                resume(original, node.read, t)
                resume(elf, probe.read, a)
            else:
                pc_rela(text, syms, at+off, a-at-off-4, kind)
            fields.append(dict(offset=off, width=4, kind=k, addend=add, symbol=symbol,
                               target_va=t, probe_va=a, target_reference=meaning, probe_reference=name))
        comparison = validate(y, x, at, va, fields)
        for k in range(size):
            bad = bytearray(y)
            bad[k] ^= 1
            reject(validate, bad, x, at, va, fields)
        for k in range(len(fields)):
            reject(validate, y, x, at, va, fields[:k]+fields[k+1:])
        reject(validate, y[:-1], x, at, va, fields)
        report['records'].append(dict(node=left, probe=right, symbol=probe.symbols[at][0],
                                      target_sha256=digest(x), linked_sha256=digest(y),
                                      offset=len(blob), relocations=fields, comparison=comparison))
        blob += y
    report['insertions'] = insert_calls(node, probe, text, syms, mapping)
    for va in INSERTS:
        body, row = insert_body(node, probe, original, elf, text, syms, mapping, va, len(blob))
        blob += body
        report['records'].append(row)
    return blob, report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(target) == v.SHA, 'target digest')
    node = Image(target, True)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [examine(node, build(Path(directory)/run)) for run in ('a', 'b')]
    require(first == second, 'rebuild drift')
    blob, report = first
    for suffix, data in [('bin', blob), ('json', (json.dumps(report, indent=1)+'\n').encode())]:
        file = HERE/('integrated.'+suffix)
        if args.write:
            file.write_bytes(data)
        require(file.read_bytes() == data, 'comparison drift')
    print('Two identical comparisons, five tag 155 calls, 225 jump-table slots.')
    for r in report['records']:
        c = r['comparison']
        print(hex(r['node']['start']), c['raw_equal_bytes'], '/', c['bytes'], 'raw equal,',
              c['non_relocation_bytes'], 'equal outside', len(r['relocations']), 'RELA')
    print('Rejected', len(blob), 'single byte changes,',
          sum(len(r['relocations']) for r in report['records']), 'omissions and 8 truncations.')


if __name__ == '__main__':
    main()
