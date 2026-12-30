"""RE-002 (#3929): serde_json pretty collect_seq over a two-form (tree or deque) pair store.

--generate DEPS  compare the rebuilt serde_core collect_seq bodies with every node #115
                 .text FDE that has no registered window, and write census.json and bodies.bin
--verify         recheck the committed records offline (add --rebuild to rebuild the harness)
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET_REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = 'node115-i3929-psj-'
CRATES = ['hl_i3929_psj_' + c for c in 'abcdgh']
SEQ = re.compile(r'^_ZN10serde_core3ser10Serializer11collect_seq17h[0-9a-f]{16}E')
BASIS = 'Complete node #115 .eh_frame .text FDE with the extent of one rustc 1.95.0 object function'

spec = importlib.util.spec_from_file_location(
    'i3929_dw1_census_for_psj', ROOT / 'research/work-items/RE-002-i3929-dep-coverage-wave1/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def functions(obj):
    """Yield (symbol, body, relocations with callee names) for each whole-section function."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    size, count, _ = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * size)
          for i in range(count or struct.unpack_from('<Q', obj, shoff + 32)[0])]
    sym = next(s for s in sh if s[1] == 2)
    strings = sh[sym[6]][4]
    rela = {s[7]: s for s in sh if s[1] == 4}
    names, places = [], []
    for i in range(sym[5] // 24):
        st, info, _, shn, value, length = struct.unpack_from('<IBBHQQ', obj, sym[4] + i * 24)
        start = strings + st
        names.append(obj[start:obj.index(bytes(1), start)].decode())
        places.append((shn, info & 15, value, length))
    own = {p[0]: n for n, p in zip(names, places) if p[1] == 2 and p[2] == 0}
    for name, (shn, kind, value, length) in zip(names, places):
        if kind != 2 or not length or value or not 0 < shn < len(sh) or sh[shn][5] != length:
            continue
        rels = []
        if shn in rela:
            r = rela[shn]
            for pos in range(r[4], r[4] + r[5], 24):
                off, info, add = struct.unpack_from('<QQq', obj, pos)
                idx = info >> 32
                rels.append((off, info & 0xffffffff, add, names[idx] or own.get(places[idx][0], '')))
        yield name, obj[sh[shn][4]:sh[shn][4] + length], sorted(rels)


def fixed_bytes(body, rels):
    masked = set()
    for off, kind, _, _ in rels:
        masked.update(range(off - 4 if kind in (41, 42) else off, off + 4))
    return [i for i in range(len(body)) if i not in masked]


def role(symbol):
    """Name the harness callee without its hash; crate-local symbols are stand-ins."""
    plain = re.split(r'17h[0-9a-f]{16}E', symbol)[0]
    return 'stand-in: ' + re.sub(r'hl_i3929_psj_[a-z]', 'harness', plain) if 'hl_i3929_psj_' in plain else plain


def templates(deps):
    out = {}
    for crate in CRATES:
        objects = sorted(deps.glob(f'{crate}-*.{crate}.*.rcgu.o'))
        if not objects:
            raise SystemExit(f'no objects for {crate} in {deps}')
        funcs = [f for o in objects for f in functions(o.read_bytes())]
        by_name = {n: (b, r) for n, b, r in funcs}
        for name, body, rels in funcs:
            if not SEQ.match(name) or any(k not in (2, 4, 9, 41, 42) for _, k, _, _ in rels):
                continue
            fixed = fixed_bytes(body, rels)
            key = (bytes(body[i] for i in fixed), tuple(r[:3] for r in rels))
            calls = [(off, callee) for off, kind, _, callee in rels if kind == 4]
            out.setdefault(key, []).append((crate, name, body, rels, fixed, calls, by_name))
    return out


class Node:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        assert sha(self.data) == TARGET_SHA256
        self.text, self.locations, _, self.fdes = base.load_node115_elf(self.data)

    def code(self, start, end):
        off = self.text['offset'] + start - self.text['address']
        return self.data[off:off + end - start]

    def callee(self, start, offset):
        return start + offset + 4 + struct.unpack('<i', self.code(start + offset, start + offset + 4))[0]


def check_calls(node, start, calls, by_name):
    """Compare each library callee body with the function that #115 calls at the same place."""
    rows = {}
    for off, callee in calls:
        dest = node.callee(start, off)
        label = role(callee)
        if label.startswith('stand-in') or callee not in by_name:
            state = 'not compared'
        else:
            body, rels = by_name[callee]
            end = node.fdes.get(dest)
            if end is None:
                state = 'no FDE'
            elif end - dest != len(body):
                state = 'different length'
            else:
                other = node.code(dest, end)
                same = all(other[i] == body[i] for i in fixed_bytes(body, rels))
                state = 'equal outside relocations' if same else 'different bytes'
        rows.setdefault((label, dest, state), []).append(off)
    return [{'callee': n, 'destination': d, 'body': s, 'sites': o}
            for (n, d, s), o in sorted(rows.items(), key=lambda kv: kv[1][0])]


def generate(deps):
    node = Node()
    taken = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX))
    by_size = {}
    i = 0
    for s, e in sorted(node.fdes.items()):
        while i < len(taken) and taken[i][1] <= s:
            i += 1
        if i == len(taken) or taken[i][0] >= e:
            by_size.setdefault(e - s, []).append(s)
    found = {}
    for group in templates(deps).values():
        _, _, body, rels, fixed, _, _ = group[0]
        rows = [{'offset': o, 'width': 4, 'kind': k, 'addend': a} for o, k, a, _ in rels]
        for s in by_size.get(len(body), []):
            target = node.code(s, s + len(body))
            if any(target[i] != body[i] for i in fixed):
                continue
            relocs = base.resolve_relocations(body, target, rows)
            result = compare(body, target, relocs)
            locs = base.check_location_proof(node.data, node.text, node.locations, s, relocs)
            if not result['relocation_qualified'] or locs is None:
                continue
            best = None
            for crate, name, cand, _, _, calls, by_name in group:
                table = check_calls(node, s, calls, by_name)
                score = (sum(r['body'].startswith('equal') for r in table),
                         -sum(r['body'].startswith('different') for r in table))
                if best is None or score > best[0]:
                    best = (score, crate, name, cand, table)
            assert s not in found
            found[s] = (best, relocs, result, locs)
    bodies, offsets, records = bytearray(), {}, []
    for s, ((_, crate, name, body, table), relocs, result, locs) in sorted(found.items()):
        digest = sha(body)
        if digest not in offsets:
            offsets[digest] = len(bodies)
            bodies += body
        records.append({
            'id': WINDOW_PREFIX + format(s, 'x'), 'start': s, 'end': s + len(body), 'bytes': len(body),
            'target_body_sha256': sha(node.code(s, s + len(body))), 'harness_crate': crate,
            'source_symbol': name, 'source_body_sha256': digest, 'source_offset': offsets[digest],
            'raw_equal_bytes': result['raw_equal_bytes'], 'locations': locs, 'calls': table,
            'relocations': relocs})
    states = {}
    for r in records:
        for c in r['calls']:
            states[c['body']] = states.get(c['body'], 0) + 1
    (HERE / 'bodies.bin').write_bytes(bodies)
    doc = {'schema_version': 1, 'target': TARGET, 'target_sha256': TARGET_SHA256,
           'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)', 'window_count': len(records),
           'total_bytes': sum(r['bytes'] for r in records),
           'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
           'unique_bodies': len(offsets), 'bodies_sha256': sha(bodies),
           'callee_rows': dict(sorted(states.items())), 'records': records}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
    print({k: doc[k] for k in ('window_count', 'total_bytes', 'raw_equal_bytes', 'unique_bodies', 'callee_rows')})


def build_delta(records, bodies_sha, census_sha):
    windows = [{
        'id': r['id'], 'component': 'foundation', 'target': 'node115', 'start': r['start'], 'end': r['end'],
        'label': 'serde_core 1.0.229 Serializer::collect_seq for serde_json PrettyFormatter over a tree-or-deque '
                 'pair store [stand-in key and value types] (%#x)' % r['start'],
        'source_kind': 'published-crate rebuild', 'target_body_sha256': r['target_body_sha256'],
        'boundary_basis': BASIS, 'evidence': PACKET_REL + '/census.json',
        'source': {'path': PACKET_REL + '/bodies.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                   'length': r['bytes'], 'body_sha256': r['source_body_sha256']},
        'dependency': 'vendored-crates', 'dependency_identity': 'vendored-crates:serde_core',
        'relocations': {'path': PACKET_REL + '/census.json', 'pointer': ['records', i, 'relocations']},
    } for i, r in enumerate(records)]
    return {'windows': windows, 'evidence_sha256': {
        PACKET_REL + '/census.json': census_sha, PACKET_REL + '/bodies.bin': bodies_sha}}


def verify(rebuild=False):
    node = Node()
    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes()
    assert sha(bodies) == doc['bodies_sha256']
    built = None
    if rebuild:
        out = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'work/i3929/pair-store-json-seq'))
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS='-C save-temps')
        subprocess.check_call(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target',
                               'x86_64-unknown-linux-gnu', '--manifest-path', str(HERE / 'harness/Cargo.toml')],
                              env=env)
        built = {sha(t[2]) for g in templates(out / 'x86_64-unknown-linux-gnu/release/deps').values() for t in g}
    previous = total = raw = 0
    for r in doc['records']:
        s, e = r['start'], r['end']
        assert r['id'] == WINDOW_PREFIX + format(s, 'x') and s >= previous and node.fdes.get(s) == e
        previous = e
        body = bodies[r['source_offset']:r['source_offset'] + r['bytes']]
        assert sha(body) == r['source_body_sha256'] and (built is None or sha(body) in built)
        target = node.code(s, e)
        assert sha(target) == r['target_body_sha256'] and SEQ.match(r['source_symbol'])
        result = compare(body, target, r['relocations'])
        assert result['relocation_qualified'] and result['raw_equal_bytes'] == r['raw_equal_bytes']
        assert base.check_location_proof(node.data, node.text, node.locations, s, r['relocations']) == r['locations']
        for c in r['calls']:
            assert all(node.callee(s, o) == c['destination'] for o in c['sites'])
        total += e - s
        raw += result['raw_equal_bytes']
    assert (len(doc['records']), total, raw) == tuple(
        doc[k] for k in ('window_count', 'total_bytes', 'raw_equal_bytes'))
    print(f'VERIFIED: {len(doc["records"])} FDEs, {total:,} B ({raw:,} raw-equal)'
          + (', every body rebuilt' if rebuild else ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--generate', type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    a = parser.parse_args()
    generate(a.generate) if a.generate else verify(a.rebuild)
