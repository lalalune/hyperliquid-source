"""RE-001 #3929. Static component closure at a frozen registry revision."""
from collections import Counter, defaultdict, deque
import csv
import io
import gzip
import hashlib
import json
import multiprocessing
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
sys.path[:0] = [str(ITEMS / 'RE-011-i3922-evm-rpc-owned-inventory'),
                str(ITEMS / 'RE-001-node115-fde-component-ownership')]
import inventory as rpc
import ownership

REV = 'c7571fdad16640f50c6e88390b66b28d0e509279'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LANE = 'bridge evm staking dex-registry l1-shared info-api evm-rpc'.split()
WORK = ROOT / 'work' / 'seven'
WORK.mkdir(exist_ok=True)
digest = lambda b: hashlib.sha256(b).hexdigest()


def scan(job):
    start, body = job
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end = start + len(body)
    refs, indirect = set(), []
    pos = start
    for a, size, op, operands in md.disasm_lite(body, start):
        pos = a + size
        branch = op == 'call' or op.startswith('j')
        if branch and operands.startswith('0x'):
            dest = int(operands, 16)
            if not start <= dest < end:
                refs.add((dest, 'call' if op == 'call' else 'jump', a))
        elif '[rip ' in operands:
            expr = operands.split('[rip ')[1].split(']')[0]
            dest = pos + int(expr.replace(' ', ''), 0)
            refs.add((dest, op if branch else 'ref', a))
        elif branch:
            indirect.append(a)
    if pos != end:
        raise ValueError(f'incomplete decode at {pos:#x}')
    return start, sorted(refs), indirect


class Graph(rpc.Graph):
    """Retain operand sites and edge kinds in addition to the RPC graph."""
    def __init__(self, data, cache):
        if digest(data) != SHA:
            raise ValueError('wrong node')
        self.data = data
        sections = rpc.fde_extents.sections(data)
        self.sec = {s['name']: s for s in sections}
        _, fdes = rpc.fde_extents.eh_frame_records(data, sections)
        text = self.sec['.text']
        self.end = {f['start']: f['end'] for f in fdes if self.within('.text', f['start'])
                    and self.within('.text', f['end'] - 1)}
        self.starts = sorted(self.end)
        if not (len(self.starts) == 135313):
            raise AssertionError()
        if not (all(self.end[a] <= b for a, b in zip(self.starts, self.starts[1:]))):
            raise AssertionError()
        rel = self.sec['.rela.dyn']
        self.rel = {slot: dest for slot, typ, dest in struct.iter_unpack(
            '<QQq', data[rel['offset']:rel['offset'] + rel['size']]) if typ & 0xffffffff == 8}
        self.sites, self.refs, self.indirect = {}, {}, {}
        path = WORK / 'scan.jsonl'
        if not cache:
            off = text['offset'] - text['address']
            jobs = ((a, data[a + off:self.end[a] + off]) for a in self.starts)
            with multiprocessing.Pool(4) as pool, path.open('w') as out:
                for row in pool.imap(scan, jobs, chunksize=128):
                    print(json.dumps(row, separators=(',', ':')), file=out)
        with path.open() as stream:
            for f, sites, indirect in map(json.loads, stream):
                self.sites[f] = sites
                self.refs[f] = sorted({x for x, _, _ in sites})
                self.indirect[f] = indirect
        if not (sorted(self.refs) == self.starts):
            raise AssertionError()
        self.build()


# Names of records, not individual common field names. A hit can be inlined.
WORDS = {
    'bridge': 'BridgeEpoch BridgeValidator BridgeEvent Bridge2 BridgeRequest',
    'evm': 'EvmTxHash EvmBroadcaster EvmBlockWire EvmDbSerde EvmTxType',
    'staking': 'StakingLink Delegations EpochState ValidatorState',
    'dex-registry': 'Hip3Deployer Hip3Schema Hip3StarState Hip3BackstopLiquidatorMode Hip3CrossMarginTradingMode MainOrHip3',
    'l1-shared': 'RawSignatureTracker EventContextId TokenId',
    'info-api': 'InfoRequest InfoResponse',
    'evm-rpc': 'ParamsObject EvmRpcConfig eth_sendRawTransaction',
}
terms = {p + w.encode(): (c, w) for c, names in WORDS.items() for w in names.split()
         for p in (b'', b'struct ', b'enum ')}
pattern = re.compile(b'|'.join(sorted(terms, key=len, reverse=True)))


def frozen(name):
    raw = subprocess.check_output(['git', 'show', REV + ':research/work-items/' + name], cwd=ROOT)
    if raw.startswith(b'version https://git-lfs'):
        sha = raw.split(b'oid sha256:')[1].split()[0].decode()
        raw = (ITEMS / name).read_bytes()
        if digest(raw) != sha:
            raise ValueError(f'need materialized {name} from {REV}')
    return raw


def reviewed(g):
    # Keep the prior rule visible even when a later registration takes precedence.
    by = defaultdict(lambda: defaultdict(set))
    raw = gzip.decompress(frozen('RE-001-node115-function-owners/owners.tsv.gz'))
    for row in csv.DictReader(raw.decode().splitlines(), delimiter='\t'):
        f = int(row['start_va'], 16)
        if not (g.end[f] == int(row['end_va'], 16)):
            raise AssertionError()
        c = row['owner'].removeprefix('component:')
        if row['class'] == 'proved' and row['rule'] in ('own-type', 'own-location'):
            by[f][c].add(row['rule'])
    for c, source in (
        ('evm', 'RE-011-node115-evm-function-ownership/verdicts.tsv'),
        ('staking', 'RE-008-i3928-staking-residual-ownership-115/ownership.tsv'),
        ('l1-shared', 'RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv'),
    ):
        for row in csv.DictReader(frozen(source).decode().splitlines(), delimiter='\t'):
            f = int(next(iter(row.values())), 16)
            end = f + int(row['bytes']) if 'bytes' in row else int(row.get('end') or row['end_va'], 16)
            if not (g.end[f] == end):
                raise AssertionError()
            grade = row.get('claim') or row.get('grade') or row['status']
            if row['owner'] == c and grade in ('intrinsic', 'inferred', 'established', 'own-location', 'prior-packet', 'tracker-run'):
                by[f][c].add(grade)
    for f in (0x43523d0, 0x44d5f70):
        by[f]['bridge'].add('upper-residuals')
    return by


def mapped():
    roots = defaultdict(dict)
    for c in LANE:
        path = next(ITEMS.glob(f'RE-0*-node115-{c}-mapped-inventory/inventory.tsv'), None)
        if c == 'dex-registry':
            roots[0x4527670][c] = 'state-index'
            continue
        with io.StringIO(frozen(path.relative_to(ITEMS).as_posix()).decode()) as stream:
            for r in csv.DictReader(stream, delimiter='\t'):
                tags = r.get('categories', r.get('sources', ''))
                if c == 'evm-rpc':
                    tags = 'method' if r['in_method_xref'] == '1' else ''
                if re.search('nonpanic|business|src_cited|read_precompile|query_chain|response_|dispatcher_map|method|state_reader', tags):
                    roots[int(next(iter(r.values())), 16)][c] = tags
    return roots


def snapshot(g):
    # The merged registry at REV was ahead of its generated catalogue.
    raw = subprocess.check_output(['git', 'show',
        '6a81aef0570729fe640aa6152ee49b4678e0372a:research/catalogue/byte-coverage.json'], cwd=ROOT)
    sha = 'c442a801e1a05dc699d8a5d99ccb2b20e4c68fcbad990244c01485430f316cda'
    if digest(raw) != sha:
        raise ValueError('regenerate coverage at ' + REV)
    doc = json.loads(raw)
    if not (doc['targets']['node115']['sha256'] == SHA):
        raise AssertionError()
    windows, exceptions = {}, []
    for w in doc['windows'] + doc.get('extent_mismatches', []):
        a = w['start']
        if w['target'] != 'node115':
            continue
        if g.end.get(a) != w['end']:
            if w['component'] in LANE and 'dependency' not in w:
                exceptions.append(w['id'])
            continue
        if not (a not in windows):
            raise AssertionError()
        owner = 'dep/' + w['dependency'] if 'dependency' in w else w['component']
        status = ('extent' if w.get('comparison_mode') == 'extent-mismatch' else
                  'raw' if w['raw_equal'] else 'reloc' if w['relocation_qualified'] else 'different')
        windows[a] = owner, status, w['id']
    return windows, digest(raw), exceptions


def anchors(g):
    locations = defaultdict(set)
    comps = json.loads(subprocess.check_output(['git', 'show', REV + ':research/components.json'], cwd=ROOT))['components']
    strings = defaultdict(set)
    evidence = defaultdict(set)
    paths = {x: g.location(x) for x in g.rel if g.within('.data.rel.ro', x)}
    for f, refs in g.refs.items():
        for x in refs:
            if loc := paths.get(x):
                path, line, col = loc
                if c := ownership.component(path, comps):
                    locations[f].add(c)
                    if c in LANE:
                        evidence[f].add(f'{x:x}={path}:{line}:{col}')
            dest = g.rel.get(x, x)
            if g.within('.rodata', dest):
                hit = pattern.match(g.data, dest - g.sec['.rodata']['address'] + g.sec['.rodata']['offset'])
                if hit:
                    c, name = terms[hit[0]]
                    strings[f].add(c)
                    evidence[f].add(f'{x:x}>{dest:x}={name}')
    return locations, strings, evidence


def join(values):
    return ','.join(sorted(values)) or '-'


def walk(g, seeds, windows):
    queue = deque(('f', f) for f in sorted(seeds))
    parent = dict.fromkeys(queue)
    while queue:
        n = queue.popleft()
        if n[0] == 'f' and n[1] in windows and n[1] not in seeds:
            continue
        for dest in sorted(g.edges.get(n, ())):
            if dest not in parent:
                parent[dest] = n
                queue.append(dest)
    return parent


def vtable(g, base):
    if not g.within('.data.rel.ro', base) or base + 24 not in g.rel:
        return False
    drop, size, align = struct.unpack('<QQQ', g.read(base, 24))
    return (g.rel.get(base, drop) in g.end or (base not in g.rel and drop == 0)) and (
        0 < align <= 2**29 and align & (align - 1) == 0 and size % align == 0 and
        g.rel[base + 24] in g.end)


def xrefs(g, members, write):
    """All first-hop function operands, unresolved transfers and relocated table slots."""
    incoming = defaultdict(list)
    tables = defaultdict(list)
    for slot, dest in sorted(g.rel.items()):
        if dest in g.end and g.writable(slot) and not g.within('.got', slot):
            base = g.obj(slot)
            tables[base].append((slot, dest))
            incoming[dest].append((base, slot))
    rows = []
    counts = {}
    for c in LANE:
        count = Counter()
        for f in sorted(members[c]):
            refs = []
            for x, op, site in g.sites[f]:
                y = g.rel.get(x, x) if g.within('.got', x) else x
                dest = g.func(y)
                if dest is not None:
                    kind = op if x == y else 'got-' + op
                    refs.append(f'{site:x}:{kind}>{y:x}')
                    count[kind] += 1
                    if dest != y:
                        count['interior'] += 1
                elif g.writable(x) and not g.within('.got', x) and g.obj(x) in tables:
                    kind = 'vtable' if vtable(g, g.obj(x)) else 'table'
                    for slot, to in tables[g.obj(x)]:
                        refs.append(f'{site:x}:{kind}@{slot:x}>{to:x}')
                        count[kind] += 1
                elif op != 'ref':
                    refs.append(f'{site:x}:{op}?{x:x}')
                    count['unresolved'] += 1
            slots = [f'{base:x}+{slot-base:x}' for base, slot in incoming[f]]
            count['address_slots'] += len(slots)
            rows.append((c, hex(f), join(refs), join(slots), join(hex(i) for i in g.indirect[f])))
        counts[c] = dict(count)
    emit('xrefs.tsv', 'component start edges incoming_data indirect', rows, write)
    return counts


def report(g, write):
    windows, sha, exceptions = snapshot(g)
    loc, names, proof = anchors(g)
    maps = mapped()
    prior = reviewed(g)
    if not (set(maps) <= set(g.starts)):
        raise AssertionError()
    if not ({a for a in g.starts if 'bridge' in loc[a]} == {
        int(r.split()[0], 16) for r in (ITEMS / 'RE-001-node115-fde-component-ownership' /
        'location-functions.tsv').read_text().splitlines()[1:] if 'bridge' in r.split()[2].split(',')}):
        raise AssertionError()
    if not (loc[0x44d6400] or 'bridge' in maps[0x44d6400]):
        raise AssertionError()
    if not ('evm-rpc' in names[0x17512c0]):
        raise AssertionError()
    lane = set(LANE)
    root = defaultdict(set)
    for f in g.starts:
        owner = windows.get(f, ('-',))[0]
        if owner in lane:
            root[owner].add(f)
        for c in ((loc[f] | names[f] | set(prior.get(f, {}))) & lane) | set(maps.get(f, {})):
            root[c].add(f)
    reached = defaultdict(set)
    paths = {}
    for c in LANE:
        seeds = {f for f in root[c] if f not in windows or windows[f][0] == c}
        parents = walk(g, seeds, windows)
        for n in parents:
            kind, f = n
            if kind != 'f':
                continue
            reached[f].add(c)
            if f not in windows and f not in seeds:
                via = []
                while parents[n]:
                    n = parents[n]
                    via.append(n[0] + format(n[1], 'x'))
                    if n[0] == 'f':
                        break
                paths[c, f] = '>'.join(reversed(via))
    # Preserve each physical FDE once. A candidate needs more than a caller.
    rows = []
    groups = defaultdict(list)
    text = g.sec['.text']
    off = text['offset'] - text['address']
    for f in g.starts:
        groups[digest(g.data[f + off:g.end[f] + off])].append(f)
    twin = {f: min(v) for v in groups.values() if len(v) > 1 for f in v}
    members = defaultdict(set)
    summary = dict(target=SHA, revision=REV, coverage_sha256=sha, non_exact=exceptions,
                   fdes=len(g.starts), operands=sum(map(len, g.sites.values())), components={})
    for f in sorted(set.union(*root.values()) | {f for f in reached if f not in windows}):
        owner, status, wid = windows.get(f, ('-', 'open', '-'))
        seeds = {c for c in LANE if f in root[c]}
        callers = g.referrers(f)
        known = {windows[a][0] for a in callers if a in windows}
        fp = {c for c in known if not c.startswith('dep/')}
        proposed = '-'
        if owner in lane:
            members[owner].add(f)
        elif owner == '-' and len(seeds) == 1:
            c = next(iter(seeds))
            tags = maps.get(f, {}).get(c, '')
            business = re.search('business|nonpanic|response_wrapper|response_serializer|state-index|method', tags)
            corroborated = ((business and 'fork_boundary' not in tags) or
                            (fp == {c} and (c in names[f] or c in loc[f])) or
                            (c in loc[f] and (tags or c in names[f])))
            reviewed_owners = set(prior.get(f, {}))
            if reviewed_owners == {c} or (not reviewed_owners and loc[f] <= {c} and corroborated):
                proposed = c
                members[c].add(f)
        rows.append([hex(f), hex(g.end[f]), owner, status, proposed, wid, join(loc[f]), join(proof[f]),
                     join(k + '=' + join(v) for k, v in prior.get(f, {}).items()),
                     join(f'{c}={tag}' for c, tag in maps.get(f, {}).items()), join(seeds),
                     join(reached[f]), join(c + '=' + paths[c, f] for c in reached[f] if (c, f) in paths),
                     len(callers), join(known), join(hex(a) for a in sorted(callers)[:3]),
                     hex(twin[f]) if f in twin else '-'])
    for c in LANE:
        own = members[c]
        stats = Counter(windows.get(a, ('-', 'open'))[1] for a in own)
        edges = Counter()
        for f, cs in reached.items():
            if c in cs and f not in own:
                edges['dependency' if f in windows and windows[f][0].startswith('dep/') else
                      'other' if f in windows else 'open'] += 1
        summary['components'][c] = dict(measured=len(own), size=sum(g.end[a]-a for a in own),
            split=dict(stats), reachable_outside=dict(edges), seeds=len(root[c]),
            foreign_seeds=sum(f in windows and windows[f][0] != c for f in root[c]),
            raw_twin_members=len(own & twin.keys()), indirect=sum(len(g.indirect[a]) for a in own))
    if not (sum(map(len, members.values())) == len(set.union(*members.values()))):
        raise AssertionError()
    emit('members.tsv', 'start end registry comparison proposed id locations anchors prior mapped roots reach parent referrers caller_owners sample raw_group', rows, write)
    summary['operands_by_component'] = xrefs(g, members, write)
    if not (vtable(g, 0x63fe8e0) and not vtable(g, 0x63fe8e8)):
        raise AssertionError()
    if not (g.rel[0x63fe8e0] == 0x1569d30 and g.rel[0x63fe8f8] == 0x1457040):
        raise AssertionError()
    if not (g.func(0x2bc3320) == 0x2bc3310 and g.func(0x2bc3321) != 0x2bc3310):
        raise AssertionError()
    if not (g.referrers(0x2bc3310) == {0x1af49d0}):
        raise AssertionError()
    if not (all(a in members['dex-registry'] for a in (0x2bc3310, 0x449fd20, 0x549e040))):
        raise AssertionError()
    if not (not any(a in own for own in members.values() for a in (0x17bf880, 0x2f59670, 0x47b46f0))):
        raise AssertionError()
    print(json.dumps(summary, indent=2, sort_keys=True))
    save('summary.json', json.dumps(summary, indent=2, sort_keys=True) + '\n', write)
    return members, windows


def save(name, contents, write):
    if write:
        (HERE / name).write_text(contents)
    elif (HERE / name).read_text() != contents:
        raise ValueError(f'replay differs: {name}')


def emit(name, fields, rows, write):
    raw = '\t'.join(fields.split()) + '\n'
    save(name, raw + ''.join('\t'.join(map(str, row)) + '\n' for row in rows), write)


if __name__ == '__main__':
    graph = Graph(rpc.TARGET.read_bytes(), '--cache' in sys.argv)
    report(graph, '--write' in sys.argv)
