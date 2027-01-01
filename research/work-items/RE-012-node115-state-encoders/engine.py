'''Build a packet's harness and compare its functions with node 115.

A packet directory holds packet.json, harness/, bodies.bin and records.json; its rebuild.py calls main().
Without arguments: replay the stored bodies against the target, then run the negative controls.
--build DIR compiles every configuration of packet.json into DIR and searches all target functions again.
--write stores that result and registers its windows in the shard of this part.
--register registers the stored result again, after a change of packet.json.
--callees lists each callee with its compiled size, target size and the registered window at the target address.

A function is accepted when the whole target FDE has the same length and the same bytes outside the compiler's
relocation fields, every literal and jump table it refers to is equal, and every source symbol is one target
address. Compiled and target sizes of the callees are recorded, equal or not.
Functions listed under withheld in packet.json are compared and stored but not registered: another shard has
their extent.
'''
import argparse
import collections
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
spec = importlib.util.spec_from_file_location('re010_serializers', ROOT / 'research/work-items/RE-010-alt-action-serializers/rebuild.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
from byte_progress import compare, digest, load_registry, require  # noqa: E402

SHARD = 'research/byte-windows/transport-p01.json'
NEWLINE = chr(10)
FIXED = Path('/tmp/node115-re012-transport-p01')  # cargo hashes dependency paths into crate names, which order the units
PCREL, CALLS = 2, (4, 9, 41, 42)


class Image(S.Image):
    def __init__(self, data):
        super().__init__(data)
        self.slots = {}
        for s in self.sections:
            if s['name'] == '.rela.dyn':
                for at, info, addend in S.rows(data[s['offset']:s['offset'] + s['size']]):
                    if info & 0xffffffff == 8:
                        self.slots[at] = addend

    def callee(self, start, field):
        '''Function behind a call operand: direct, or the target of its GOT slot (the slot itself for imports).'''
        at = self.operand(start, field['offset'])
        return self.slots.get(at, at) if field['kind'] in CALLS[1:] else at


def functions_of(directory):
    functions, shared, sizes = {}, {}, {}
    for path in sorted(directory.glob('*.o')):
        if path.read_bytes()[1:4] == b'ELF':
            found, data = S.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                sizes[name] = len(body)
                functions.setdefault((name, body), (name, body, fields))
    for name, body, fields in functions.values():
        yield name, body, [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == PCREL else w) for f, w in fields], sizes


def build(directory, work, packet):
    FIXED.symlink_to(ROOT)  # fails if another build is using it
    out = []
    try:
        for c in packet['configurations']:
            target = work.resolve() / c['name']
            require(not target.exists(), f'{target} must be new')
            env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target))
            if c.get('units'):
                env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(c['units'])
            manifest = FIXED / directory.relative_to(ROOT) / 'harness/Cargo.toml'
            subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path', str(manifest),
                            '--features', c.get('features', '')], check=True, env=env)
            out += [(c['name'], *f) for f in functions_of(target / 'release/deps')]
    finally:
        FIXED.unlink()
    return out


def rule(packet, symbol):
    return next((r for r in packet['rules'] if re.search(r['symbol'], symbol)), None)


def check(image, start, body, fields):
    '''Number of equal literal operands, or None if the target function is not this source.'''
    target = image.body(start)
    masked = {f['offset'] + i for f, _ in fields for i in range(4)}
    if len(target) != len(body) or any(a != b for i, (a, b) in enumerate(zip(body, target)) if i not in masked):
        return None
    checked, seen = [S.refers(image, start, f['offset'], w) for f, w in fields], {}
    for f, w in fields:
        if w[0] == 'symbol' and f['kind'] in CALLS:
            at = image.callee(start, f)
            if seen.setdefault(w[1], at) != at:
                return None
    return None if False in checked else checked.count(True)


def offset_data(packet, what):
    '''A packet may accept references into a data object (addend other than -4). They are masked and recorded only.'''
    return packet.get('offset_data', False) and what[0] == 'data'


def search(image, functions, packet, taken):
    by_size, best = collections.defaultdict(list), {}
    for start, end in image.ends.items():
        if hex(start) in packet.get('withheld', {}) or not any(a < end and start < b for a, b in taken[start >> 12]):
            by_size[end - start].append(start)
    for order, (configuration, name, body, fields, sizes) in enumerate(functions):
        if (not rule(packet, name) or len(body) - 4 * len(fields) < 20
                or any(f['kind'] not in (PCREL,) + CALLS or f['addend'] != -4 and not offset_data(packet, w) for f, w in fields)):
            continue
        for start in by_size[len(body)]:
            literals = check(image, start, body, fields)
            if literals is None:
                continue
            callees = []
            for f, w in fields:
                if w[0] == 'symbol' and f['kind'] in CALLS:
                    at = image.callee(start, f)
                    row = [S.short(w[1]), sizes.get(w[1]), hex(at), image.ends[at] - at if at in image.ends else None]
                    if row not in callees:
                        callees.append(row)
            unequal = [c[0] for c in callees if None not in c and c[1] != c[3]]
            key = sum(bool(rule(packet, c)) for c in unequal), len(unequal), S.short(name), order
            if start not in best or key < best[start][0]:
                best[start] = key, configuration, name, body, fields, callees, literals
    return best


def name_of(symbol, fields):
    '''Short symbol name, or the full one when another symbol of the record has the same short name.'''
    short = S.short(symbol)
    others = {w[1] for _, w in fields if w[0] == 'symbol' and w[1] != symbol}
    return symbol if any(S.short(o) == short for o in others) else short


def store(best):
    data, offsets, records = b'', {}, []
    for start, (_, configuration, name, body, fields, callees, literals) in sorted(best.items()):
        if body not in offsets:
            offsets[body] = len(data)
            data += body
        records.append(dict(start=start, end=start + len(body), symbol=S.short(name), configuration=configuration,
                            source_offset=offsets[body], source_body_sha256=digest(body), relocations=[f for f, _ in fields],
                            refers=[[w[0], name_of(w[1], fields) if w[0] == 'symbol' else w[1]] for _, w in fields],
                            literals_equal=literals, callees=callees))
    return records, data


def stored_body(r, data):
    return data[r['source_offset']:r['source_offset'] + r['end'] - r['start']], list(zip(r['relocations'], r['refers']))


def replay(image, records, data):
    total = collections.Counter()
    for r in records:
        start = r['start']
        body, fields = stored_body(r, data)
        require(image.ends.get(start) == r['end'], f'{start:#x} is not a whole function')
        require(digest(body) == r['source_body_sha256'], 'source body digest')
        require(check(image, start, body, fields) == r['literals_equal'], f'{start:#x} differs')
        require(compare(body, image.body(start), r['relocations'])['relocation_qualified'], f'{start:#x} is not qualified')
        total.update(functions=1, bytes=len(body), literal_operands_equal=r['literals_equal'],
                     raw_equal_bytes=sum(a == b for a, b in zip(body, image.body(start))))
        for _, ours, _, theirs in r['callees']:
            total['callees_' + ('unsized' if None in (ours, theirs) else 'equal_size' if ours == theirs else 'other_size')] += 1
    return dict(total)


def controls(image, records, data):
    '''Five altered copies of one stored record, each of which must be rejected.

    Two flipped bytes, a truncated body, a changed literal (or a third flipped byte when there is no literal) and
    every callee renamed to one symbol.
    '''
    r = max(records, key=lambda r: (r['literals_equal'], len(r['callees'])))
    body, fields = stored_body(r, data)
    masked = {f['offset'] + i for f, _ in fields for i in range(4)}
    plain = [i for i in range(len(body)) if i not in masked]
    tries = [(body[:at] + bytes([body[at] ^ 1]) + body[at + 1:], fields) for at in (plain[0], plain[-1])] + [(body[:-1], fields)]
    at = next((i for i, (_, w) in enumerate(fields) if w[0] == 'bytes'), None)
    if at is None:  # no literal to alter: flip a byte in the middle instead
        middle = plain[len(plain) // 2]
        tries.append((body[:middle] + bytes([body[middle] ^ 1]) + body[middle + 1:], fields))
    else:
        text = bytes.fromhex(fields[at][1][1])
        wrong = 'bytes', (bytes([text[0] ^ 1]) + text[1:]).hex()
        tries.append((body, fields[:at] + [(fields[at][0], wrong)] + fields[at + 1:]))
    tries.append((body, [(f, ('symbol', 'one') if w[0] == 'symbol' else w) for f, w in fields]))
    rejected = sum(check(image, r['start'], *t) is None for t in tries)
    require(rejected == len(tries), f'only {rejected} negative controls were rejected')
    return rejected


def windows(image, records, packet, rel):
    seen, rows = set(), []
    for i, r in enumerate(records):
        if hex(r['start']) in packet.get('withheld', {}):
            continue
        what, key = rule(packet, r['symbol']), (r['source_offset'], r['symbol'])
        again = ' (reused for an additional target copy of the same compiled body)' if key in seen else ''
        seen.add(key)
        rows.append(dict(id=f'node115-{packet["id"]}-{r["start"]:x}', label=f'{what["label"]} ({r["start"]:#x})', component=what['component'],
                         **({'dependency': what['dependency']} if 'dependency' in what else {}), target='node115',
                         start=r['start'], end=r['end'], target_body_sha256=digest(image.body(r['start'])),
                         source=dict(path=f'{rel}/bodies.bin', encoding='binary', offset=r['source_offset'],
                                     length=r['end'] - r['start'], body_sha256=r['source_body_sha256']),
                         source_kind=('published-crate rebuild' if 'dependency' in what else 'first-party clean-room rebuild') + again,
                         boundary_basis='Complete node 115 .text FDE, equal outside the compiler relocation fields; its literals agree',
                         evidence=f'{rel}/records.json', relocations=dict(path=f'{rel}/records.json', pointer=['records', i, 'relocations'])))
    return rows


def occupied(rel):
    taken = collections.defaultdict(list)
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['source']['path'].startswith(rel + '/'):
            for page in range(w['start'] >> 12, (w['end'] >> 12) + 1):
                taken[page].append((w['start'], w['end']))
    return taken


def edit_registry(text, digests, shard):
    '''Add a shard and set evidence digests in the text of research/byte-windows.json, changing nothing else.

    The file may hold duplicate keys from merges, so it is edited as text, not serialized again.
    '''
    document = json.loads(text)
    pretty = text.startswith('{' + NEWLINE)
    for path, value in digests.items():
        old = re.compile('("' + re.escape(path) + '": ?)"[0-9a-f]{64}"')
        if old.search(text):
            text = old.sub(lambda m: m.group(1) + '"' + value + '"', text)
        elif pretty:
            text = re.sub('("evidence_sha256": \\{\n' + ')(?=( *))', lambda m: m.group(1) + m.group(2) + json.dumps(path, sort_keys=True) + ': ' + json.dumps(value, sort_keys=True) + ',' + NEWLINE, text, count=1)
        else:
            text = text.replace('"evidence_sha256":{', '"evidence_sha256":{' + json.dumps(path, sort_keys=True) + ':' + json.dumps(value, sort_keys=True) + ',', 1)
    if shard not in document['shards']:
        if pretty:
            text = re.sub('("shards": \\[\n' + ')(?=( *))', lambda m: m.group(1) + m.group(2) + json.dumps(shard, sort_keys=True) + ',' + NEWLINE, text, count=1)
        else:
            text = text.replace('"shards":[', '"shards":[' + json.dumps(shard, sort_keys=True) + ',', 1)
    after = json.loads(text)
    require(after['shards'].count(shard) == 1 and all(after['evidence_sha256'][k] == v for k, v in digests.items()), 'registry edit')
    return text


def register(directory, image, records, packet):
    rel = directory.relative_to(ROOT).as_posix()
    shard_path = packet.get('shard', SHARD)  # a packet may name its own shard
    path, registry = ROOT / shard_path, ROOT / 'research/byte-windows.json'
    shard = json.loads(path.read_text()) if path.exists() else dict(schema_version=1, windows=[])
    rows = windows(image, records, packet, rel)
    kept = [w for w in shard['windows'] if not w['source']['path'].startswith(rel + '/')]
    shard['windows'] = sorted(kept + rows, key=lambda w: w['start'])
    path.write_text(json.dumps(shard, indent=1, sort_keys=True) + NEWLINE)
    digests = {f'{rel}/{name}': digest((directory / name).read_bytes()) for name in ('bodies.bin', 'records.json')}
    registry.write_text(edit_registry(registry.read_text(), digests, shard_path))
    return rows


def main(directory):
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--callees', action='store_true')
    args = parser.parse_args()
    packet = json.loads((directory / 'packet.json').read_text())
    image = Image(S.NODE.read_bytes())
    records_path, bodies_path = directory / 'records.json', directory / 'bodies.bin'
    if args.build:
        taken = occupied(directory.relative_to(ROOT).as_posix())
        records, data = store(search(image, build(directory, args.build, packet), packet, taken))
        text = json.dumps(dict(target_sha256=S.SHA, records=records), separators=(',', ':'), sort_keys=True) + NEWLINE
        if args.write:
            records_path.write_text(text)
            bodies_path.write_bytes(data)
        else:
            require(records_path.read_text() == text and bodies_path.read_bytes() == data, 'build differs from the stored result')
            print('build reproduces the stored result')
    records, data = json.loads(records_path.read_text())['records'], bodies_path.read_bytes()
    if args.write or args.register:
        rows = register(directory, image, records, packet)
        print('registered', len(rows), 'windows,', sum(w['end'] - w['start'] for w in rows), 'bytes')
    print(json.dumps(replay(image, records, data), sort_keys=True))
    print('negative controls rejected:', controls(image, records, data))
    if args.callees:
        labels = {w['start']: w.get('label', w['id']) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for r in records:
            print(f'{r["start"]:#x}', r['end'] - r['start'], r['configuration'], r['symbol'])
            for name, ours, at, theirs in r['callees']:
                print('   ', name, ours, '->', at, theirs, labels.get(int(at, 16), 'no window')[:150])
