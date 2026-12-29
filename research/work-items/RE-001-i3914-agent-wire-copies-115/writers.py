"""RE-001 #3914. Record and tracker writers in three node #115 address ranges."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/agent_wire_copies_115.rs', '../../../src/l1-shared/src/agent_wire/tracker.rs'})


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
W = runpy.run_path(str(HERE/'verify.py'))
U = runpy.run_path(str(HERE/'tracker.py'))
x, require, pack = U['x'], U['require'], U['pack']
C, F, T, R, E, uc, encoded = (W[k] for k in ('C', 'F', 'T', 'R', 'E', 'uc', 'encoded'))
HIGH = (0x4d6eb40, 0x4d6ecc0, 0x4d6f4d0, 0x4d6f6c0)
SCOPE = {
    'six': HIGH,
    'json': (0x3be9170, 0x3be99b0, 0x28961e0, 0x28968d0, 0x4d6eef0, 0x4d6f1c0),
    'wave': (0x3be9d50,),
    'wv5r': (0x2897160, 0x4d6fce0),
}
KEYS = ['user_to_main_agent', 'user_to_extra_agents', 'agent_to_user',
        'address_to_nonce_set', 'user_to_pending_agent_removals']


def capture(folder, nd, t):
    def extract(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection=SCOPE,
                            extra=HIGH, normalize=T['normalize'])

    parent = extract(folder, nd, t)
    calls = E['extract'](folder, parent, nd, t, tracker=dict(T, extract=extract, callee=C['helper']))
    return dict(parent=parent, calls=calls)


def compare(doc, nd, t):
    parent, calls = doc['parent'], doc['calls']
    builds = {hex(a): b for b, group in SCOPE.items() for a in group}
    functions, matches = parent['functions'], parent['matches']
    require(parent['target_sha256'] == uc.SHA256 and builds.keys() == matches.keys(), 'scope')
    require({r['key'] for r in matches.values()} == functions.keys() and
            all(F['sha'](encoded(r)) == k for k, r in functions.items()), 'object records')
    inventory, history, total = F['candidates'](), F['history'](), Counter()
    rows = ['start\tbuild\tbytes\tfixed\traw\tdata\tunrecorded\tcalls\tobject']
    refs = ['start\toffset\taddress\tcontent\tprior']
    for va, m in sorted(matches.items()):
        a, build = int(va, 16), builds[va]
        require({b for b, _ in m['sources']} == {build}, 'build')
        record = functions[m['key']]
        stats, data = T['compare'](nd, t, a, record)
        n = stats['size']
        if a == 0x4d6f4d0:
            require(not history[va] and inventory[a]['audited'] == 'no', 'outside audit')
        else:
            require(history[va].keys() == data.keys(), 'history offsets')
        missing = 0
        strings = []
        for off, _, _, d in record['fields']:
            if d[0] == 'call':
                continue
            prior = history[va].get(off, 'outside audit')
            require(prior in ('equal', 'not recorded in the evidence', 'outside audit'), 'prior class')
            missing += prior != 'equal'
            if d[0] == 'bytes':
                text = bytes.fromhex(d[1]).decode()
                strings.append(text)
            else:
                require(d[0] == 'obj' and len(d[2]) == 1 and
                        bytes.fromhex(d[2][0][1][1]).rstrip(b'\0').endswith(b'/serde_json/src/ser.rs'),
                        'source location')
                raw = bytes.fromhex(d[1])
                text = 'ser.rs:%d:%d' % (int.from_bytes(raw[16:20], 'little'), int.from_bytes(raw[20:24], 'little'))
            refs.append(f'{va}\t{off}\t{data[off]:#x}\t{text}\t{prior}')
        if build == 'json':
            keys = ['v', 'a', 'internal error: entered unreachable code']
            require(strings == (keys if n == 709 else ['n']+keys) and stats['obj'] == 3, 'JSON keys')
        elif build == 'six':
            require(strings == {374: ['v', 'a'], 549: [], 482: ['n', 'v', 'a'], 767: []}[n], 'RMP keys')
        else:
            require(strings == (KEYS if build == 'wv5r' else KEYS[:4]), 'tracker keys')
        require(missing == int(inventory.get(a, {}).get('not_recorded', 0)), 'inventory')
        total.update(stats)
        total['missing'] += missing
        rows.append('\t'.join(map(str, [va, build, n, stats['fixed'], stats['raw'], len(data),
                                        missing, stats['call'], m['key']])))
    print(len(matches), 'FDEs', len(functions), 'records', F['sha'](encoded(doc)))
    print(dict(sorted(total.items())))
    edges = E['check'](nd, t, parent, calls, tracker=T, expected=total['call'])
    return {'writers.tsv': '\n'.join(rows)+'\n', 'writer-data.tsv': '\n'.join(refs)+'\n',
            'writer-calls.tsv': edges}


def fifth_key(image):
    # The 365-byte JSON body only materializes four names. Its fifth call
    # passes through a 55-byte serde_json helper before the pair writer.
    def target(pc, prefix):
        start = image.offset(pc)
        insn = image.blob[start:start+len(prefix)+4]
        require(insn.startswith(prefix), 'instruction at '+hex(pc))
        return pc+len(insn)+int.from_bytes(insn[-4:], 'little', signed=True)

    helper = target(0x3be9d50+243, b'\xe8')
    require(image.exact_fde(helper) == (0x3d2b1c0, 0x3d2b1f7), 'fifth helper')
    name = target(helper+8, bytes.fromhex('488d35'))
    data = image.offset(name)
    require(image.blob[data:data+30] == KEYS[4].encode() and
            W['A']['raw_bytes'](image, helper+15, 5) == bytes.fromhex('ba1e000000') and
            target(helper+20, b'\xe9') == 0x46591c0, 'pending key and tail')
    print('JSON fifth key', hex(helper), hex(name), KEYS[4], 'tail 0x46591c0')


def serialize(h, entry, borrowed, case):
    out, ser, agent = x.HEAP_BASE, x.HEAP_BASE+128, x.HEAP_BASE+256
    vec = ser+64 if borrowed else ser
    prefix, cap = bytes.fromhex(case['prefix_hex']), case['initial_cap']
    buf = h.alloc(cap) if cap else 1
    if prefix:
        h.put(buf, prefix)
    h.put(out, bytes(32))
    h.put(ser, bytes(32))
    h.wr(ser, vec)
    h.put(vec, pack(cap, buf, len(prefix)))
    h.wr(ser+(11 if borrowed else 27), int(case['struct_map']), 1)
    ts = case['valid_until']
    value = h.encode_opt_ts([ts[k] for k in ('ymdf', 'secs', 'frac')] if ts else None)
    value += bytes.fromhex(case['address'])
    if case['kind'] == 'extra_rmp':
        name = bytes.fromhex(case['name_hex'])*case['name_repeat']
        ptr = h.alloc(len(name)) if name else 1
        if name:
            h.put(ptr, name)
        value = pack(len(name), ptr, len(name))+value
    h.put(agent, value)
    h.m.seen.clear()
    h.m.steps = 0
    ret = h.call(entry, {x.RDI: out, x.RSI: agent, x.RDX: ser})
    require(ret == out and h.rd(out) == 0x8000000000000004, 'writer result')
    require(h.rd(vec+16) <= h.rd(vec) == h.live[h.rd(vec+8)], 'buffer bounds')
    return h.get(h.rd(vec+8), h.rd(vec+16))


def replay(image):
    rows = ['entry\tcases\tsteps\tinstructions\tFDEs']
    vectors = (HERE/'vectors.tsv').read_text().splitlines()[1:]
    for i, entry in enumerate(HIGH):
        borrowed = i % 2 == 0
        where = entry+(0x2c if i < 2 else 0x39)
        visited, count, steps = set(), 0, 0
        for case, expected in zip(W['cases'](), vectors, strict=True):
            if case['kind'] != ('main_rmp' if i < 2 else 'extra_rmp'):
                continue
            if count % 8 == 0:
                h, _ = U['setup'](image, 0, 0xa5 if borrowed else 0x5a)
            data = serialize(h, entry, borrowed, case)
            require(W['vector'](case, data) == expected, 'node output at '+hex(entry))
            visited.update(h.m.seen)
            steps += h.m.steps
            if not count:
                require(h.m.read_code(where, 5) == bytes([0x41, 0x80, 0x7e, 11 if borrowed else 27, 0]), 'flag')
                h.m.cache.clear()
                h.m.patches[where+4] = 1
                wrong = serialize(h, entry, borrowed, case)
                require(data[0] == 0x91 and wrong[0] == 0x81, 'flag control')
                h.m.cache.clear()
                del h.m.patches[where+4]
            count += 1
        fdes = sorted({image.fde(pc)[0] for pc in visited})
        rows.append(f'{entry:#x}\t{count}\t{steps}\t{len(visited)}\t'+','.join(map(hex, fdes)))
    return '\n'.join(rows)+'\n'


def run(directory=None):
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress((HERE/'writers.json.xz').read_bytes()))
    if directory:
        require(encoded(capture(directory, nd, t)) == encoded(doc), 'compiler comparison')
    tables = compare(doc, nd, t)
    image = x.load_image(x.BINARY, uc.SHA256)
    fifth_key(image)
    tables['writer-execution.tsv'] = replay(image)
    print('432 high MessagePack traces, four flag mutations detected')
    return tables


if __name__ == '__main__':
    check_manifest()
    for name, data in run(Path(sys.argv[1]) if len(sys.argv) == 2 else None).items():
        require((HERE/name).read_text() == data, name)
