"""Offline #115 checks and optional comparison to a fresh Linux native.sh run."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import json
from fixtures43 import fixtures, VENDOR, CASES, OUTPUT, CROSS
from objects43 import HERE, digest, require, extract, encode
from trace43 import ROOT, PRIOR, MODEL, TARGET, inspect, uw

BASE = 'd4566b0aaf3c228b9e6c77965a486df9ebc61e9d'
SOURCES = '673c8f2d7627833bd4d8a28995c0675975dd0ee38a4ace1fcff01bc338e414f8'
PAIRED = 'da529e9a67fe56e5f22a50f1cbf924ce5ad73572a324e617c8a080fd62487d26'


def pin_sources():
    files = (HERE / 'sources.sha256').read_bytes()
    require(digest(files) == SOURCES, 'source index')
    pairs = [r.split('  ', 1) for r in files.decode().splitlines()]
    require(len(pairs) == 23, 'source count')
    for expected, name in pairs:
        require(digest(Path(name).read_bytes()) == expected, name)
    log = (ROOT / 'RE-009-i3910-option-audit/native.log').read_text(encoding="utf-8").splitlines()
    for family in ('Exchange', 'Rpc', 'EvmState'):
        require(f'persisted {family} only=default mode=snappy bottom=inherit '
                'per-level=omitted wal=off stats=false' in log, 'option audit')
    return pairs


def check_logs(source_pairs):
    raw = (HERE / 'logs/native.log').read_bytes()
    require(digest(raw) == PAIRED, 'native log')
    log = raw.decode().splitlines()
    for version in (10506, 10600):
        require(log.count(f'runtime {version} header {version}') == 2, 'header identity')
    for path in ('native.sh', 'build.sh', 'cases.sh', 'reference.cc'):
        require(f'{digest((HERE / path).read_bytes())}  {path}' in log, 'native harness ' + path)
    for expected, name in source_pairs[:7]:
        require(f'{expected}  {Path(name).relative_to(VENDOR)}' in log, 'native source ' + name)
    require(f'{digest((PRIOR / "reference.cc").read_bytes())}  reference.cc' in log, 'SST generator')
    archives = [x for x in (PRIOR / 'native.log').read_text(encoding="utf-8").splitlines() if x.endswith('.a')]
    require(len(archives) == 6 and all(x in log for x in archives), 'dependency archive agreement')
    objects = json.loads((HERE / 'objects.json').read_bytes())
    for k, v in objects.items():
        prefixes = ('pinned-', 'current-') if v['unit'] == 'format' else ('',)
        for prefix in prefixes:
            require(f"{v['sha256']}  {prefix}{k}.bin" in log, 'prelink ' + k)
    replay = (HERE / 'logs/replay.log').read_text(encoding="utf-8").splitlines()
    require(len(replay) == 14 and replay[1:3] ==
            [PAIRED + '  ' + k + '.log' for k in ('final', 'rerun')], 'fresh repeat')
    for version in ('pinned', 'current'):
        for expected, suffix in [(CASES, '.txt'), (OUTPUT, '-sst.txt'), (CROSS, '-cross.log')]:
            line = f'{expected}  {version}{suffix}'
            require(line in log and line in replay, line)
    return {path: checksum for checksum, path in (row.split('  ', 1) for row in replay[3:])}


def check_native(work, files):
    require(encode(extract(work)) == (HERE / 'objects.json').read_bytes(), 'fresh compiler evidence')
    for version in ('pinned', 'current'):
        for filename, suffix in [('cases.txt', '.txt'), ('expected.txt', '-sst.txt'),
                                 ('logs/cross.log', '-cross.log')]:
            require((HERE / filename).read_bytes() == (work / (version + suffix)).read_bytes(),
                    'native replay ' + version + suffix)
    # Objects can legitimately differ outside the ten selected sections.
    differences = [k for k, v in files.items() if digest((work / k).read_bytes()) != v]
    print('PASS 10 complete compiler sections, RELA records and 6 native results')
    print('Full-file differences outside these checks', differences)


def run():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, help='native.sh output directory')
    parser.add_argument('--record', action='store_true', help='write this packet’s records.json')
    args = parser.parse_args()
    sources = pin_sources()
    files = check_logs(sources)
    if args.native:
        check_native(args.native, files)
    require(uw.SHA256 == TARGET, 'target selection')
    data = inspect(uw.load_target())
    data.update(base=BASE, objects=MODEL, sources=SOURCES, paired=PAIRED, fixtures=fixtures())
    b, c = data['bodies'], data['calls']
    old = json.loads((PRIOR / 'records.json').read_bytes())
    overlap = {k: sorted(set(data[k]) & set(old['fdes' if k == 'bodies' else k]))
               for k in ('bodies', 'calls')}
    require(len(overlap['bodies']) == len(overlap['calls']) == 10, 'prior overlap')
    for pc in overlap['calls']:
        require(c[pc][:2] == [old['calls'][pc][k] for k in ('owner', 'to')], 'prior calls')
    data['overlap'] = overlap
    require(len(b) == 51 and sum(x['size'] for x in b.values()) == 53847 and len(c) == 59,
            'selected static checks')
    source = data['compiler']
    require(sum(source['code_relocations'].values()) == 150 and
            sum(len(v) for v in source['tables'].values()) == 140, 'compiler checks')
    out = HERE / 'records.json'
    raw = encode(data)
    if args.record:
        out.write_bytes(raw)
    require(out.read_bytes() == raw, 'observations differ')
    print('PASS Linux x86-64 #115', TARGET, 'static only')
    print('PASS blocks41 ingress 37 FDEs 50 calls, Zstd slice 51 FDEs 53847 bytes 59 calls')
    print('Overlap 10 FDEs 10 calls, no new identity credit')
    print('PASS prior compiler sources', dict(sorted(Counter(x['packet'] for x in b.values()).items())))
    print('PASS 10 fresh sections 12163 bytes,', source['code_relocations'],
          '140 signed switch entries, 4 dynamic imports, 13 empty dictionary references')
    print('PASS displacement, field, table, PLT neighbor and trailer corruption checks')
    print('PASS 2 runs 2 codecs 12 SSTs + 12 dictionary SSTs each, 48 own + 48 cross reads each')
    print('PASS 55 cases', data['fixtures']['native']['outcomes'],
          '420 serialized requests, 1152 size-matrix requests per codec')
    print('PASS records.json', digest(raw))


if __name__ == '__main__':
    run()
