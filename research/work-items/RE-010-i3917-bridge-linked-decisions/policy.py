"""RE-010 #3917. Follow the withdrawal build to the first unmatched direct calls."""
import argparse
from collections import defaultdict
import io
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

import withdrawal as w
from withdrawal import HERE, ROOT, Image, digest, require, reject, relocs, v

KV, SECOND = 0x34affe0, 0x36e1920


def build(path):
    before, local = w.compile_candidate(path)
    policy = HERE.parent/'RE-010-i3917-bridge-vote-steps/policy.rs'
    main = path/'src/main.rs'
    source, definition = main.read_text(), policy.read_text()
    require(source.count(definition) == 1, 'local NoVoter')
    # Keep the subsequent source locations fixed.
    main.write_text(source.replace(definition, 'pub use hard_quorum_policy::NoVoter;'
                                   + '\n'*definition.count('\n')))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib',
                    '--crate-name=hard_quorum_policy', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Cembed-bitcode=yes', policy], cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Cllvm-args=-memssa-check-limit=40',
                    '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib'], cwd=path, check=True)
    return before, local, (path/'target/release/node115_error_drop').read_bytes()


def control(node, before, data):
    body, report = w.examine(node, before, data)
    require(body == (HERE/'withdrawal.bin').read_bytes() and
            (json.dumps(report, indent=1)+'\n') == (HERE/'withdrawal.json').read_text(), 'baseline')
    p = Image(data, False)
    a, = {f['probe_va'] for r in report['records'] for f in r['relocations'] if f['target_va'] == KV}
    code = p.read(a, 19)
    msg = b'attempted to instantiate uninhabited type `NoVoter`'
    require(p.symbols[a][1] == 19 and code[9] == len(msg) and
            p.read(w.destination(code, a, 4), len(msg)) == msg, 'local diagnostic')
    reject(w.compare, node, p, *relocs(ELFFile(io.BytesIO(data)), 'text'), {KV: a}, KV)
    return dict(probe=a, code=code.hex(), message=msg.decode())


def unmatched(node, p, text, t, a):
    size = node.frames[t]['end']-t
    name, length = p.symbols[a]
    x, y = node.read(t, size), p.read(a, length)
    out = dict(target=t, probe=a, symbol=name, target_size=size, probe_size=length,
               target_sha256=digest(x), probe_sha256=digest(y), source=y.hex())
    if size == length:
        fields = sorted(k-a for k in text if a <= k < a+length)
        diff = [i for i in range(size) if x[i] != y[i] and not any(o <= i < o+4 for o in fields)]
        require(t in (0x392ffe0, 0x3935fe0) and len(diff) == 14, 'unexpected equal extent')
        out.update(probe_rela_offsets=fields, differences=diff)
    return out


def groups(node, rows):
    # Conservative deduplication by complete non-field code and field layout.
    shapes = defaultdict(list)
    for r in rows:
        t = r['node']['start']
        code = bytearray(node.read(t, r['comparison']['bytes']))
        fields = [(f['offset'], f['kind']) for f in r['relocations']]
        for o, _ in fields:
            code[o:o+4] = bytes(4)
        shapes[bytes(code), tuple(fields)].append(t)
    return [sorted(set(g)) for g in shapes.values()]


def examine(node, before, local, data):
    negative = control(node, before, local)
    tracker, root = w.finalized.examine(node, data, external_policy=True)
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    blob, report = w.cleanup.inspect(node, data)
    rows = report['records']
    links = {}
    for r in [root, *rows]:
        for f in r['relocations']:
            t, a = f['target_va'], f['probe_va']
            require(links.setdefault(t, a) == a, 'root binding')
    covered = {r['node']['start'] for r in rows}
    require(all(links[r['node']['start']] == r['probe']['start'] for r in rows),
            'cleanup chain')
    pending = [t for t in links if t in node.frames and t != w.RESUME and t not in covered]
    require(len(pending) == 19, 'direct set without result cleanup')
    gaps = []
    alternate = None
    while pending:
        t = pending.pop(0)
        covered.add(t)
        a = links[t]
        if node.frames[t]['end']-t != p.symbols[a][1] or t in (0x392ffe0, 0x3935fe0):
            gaps.append(unmatched(node, p, text, t, a))
            continue
        # This one alternative cleanup is reached from the Votes specialization.
        refs = links if t != 0x36d18e0 else {k: b for k, b in links.items() if k != SECOND}
        code, row = w.compare(node, p, text, syms, refs, t)
        rows.append(dict(row, offset=len(blob)))
        blob += code
        if t == 0x36d18e0:
            alternate = refs[SECOND]
            require(alternate != links[SECOND] and refs.keys() == links.keys(), 'split cleanup')
        for f in row['relocations']:
            dest = f['target_va']
            if dest in w.HELPERS and dest not in covered and dest not in pending:
                pending.append(dest)

    require(alternate is not None, 'missing alternative')
    other, twin = w.compare(node, p, text, syms, {**links, SECOND: alternate}, SECOND)
    by_va = {r['node']['start']: r for r in rows}
    require(twin['symbol'] == by_va[SECOND]['symbol'] and
            groups(node, [twin, by_va[SECOND]]) == [[SECOND]], 'second cleanup')
    report.update(alternative=dict(twin, offset=len(blob)))
    blob += other
    require(len(by_va) == len(rows) == len({r['probe']['start'] for r in rows}) == 59, 'body count')
    require(len(gaps) == 18, 'unmatched count')
    require({t for t in links if t in node.frames and t != w.RESUME} ==
            set(by_va) | {g['target'] for g in gaps}, 'direct frontier')
    root['offset'] = len(blob)
    report.update(tracker=root, negative=negative, gaps=gaps, layouts=groups(node, rows))
    return blob+tracker, report


def check_paths(report):
    records = {r['node']['start']: r for r in report['records']}

    def destinations(t):
        return [f['target_va'] for f in records[t]['relocations']]

    for entry, vector in [(0x3cd0480, 0x3db4bb0), (0x3cd29b0, 0x3dc25e0), (0x3cdf6b0, 0x3dc54a0)]:
        require(destinations(entry).count(vector) == 1 and
                destinations(vector).count(0x43bd910) == 1, 'shared reserve')
    require(destinations(0x43bd910) == [0x64df498, 0x43bd550, 0x64df498] and
            destinations(0x43bd550) == [0x64df580, 0x64df588, 0x64df590, 0x64df480], 'growth')
    require(destinations(0x391ca70).count(KV) == 2 and
            destinations(KV) == [0x797d20, 0x64e1f18], 'NoVoter panic')
    require(len(report['layouts']) == 48 and sum(map(len, report['layouts'])) == 59, 'twins')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == v.SHA, 'node digest')
    node = Image(raw, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [examine(node, *build(Path(directory)/run)) for run in ('a', 'b')]
    require(first == second, 'build drift')
    body, report = first
    check_paths(report)
    for suffix, raw in [('bin', body), ('json', (json.dumps(report, indent=1)+'\n').encode())]:
        path = HERE/('policy.'+suffix)
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, 'comparison drift')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    print('Two clean builds. Local NoVoter rejected. External type matches both clone edges.')
    records = {r['node']['start']: r for r in report['records']}
    for label, keys in [('FDEs', records), ('layouts (lowest VA)', [min(g) for g in report['layouts']])]:
        group = [records[t]['comparison'] for t in keys]
        print(len(group), label, sum(c['raw_equal'] for c in group), 'raw equal,',
              sum(c['raw_equal_bytes'] for c in group), '/', sum(c['bytes'] for c in group),
              'raw bytes,', sum(c['non_relocation_bytes'] for c in group), 'equal outside',
              sum(c['relocation_bytes'] for c in group)//4, 'RELA fields')
    print('18 unmatched callees. Tracker still differs in six stack operands.')


if __name__ == '__main__':
    main()
