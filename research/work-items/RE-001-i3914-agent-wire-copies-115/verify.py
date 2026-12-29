"""RE-001 #3914. MainAgent and ExtraAgent, owned and borrowed MessagePack buffers."""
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
A = runpy.run_path(str(HERE.parent/'RE-010-i3914-agent-wire-emulation-115/verify.py'))
K = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-fields-115/keys.py'))
C, F, T, R, E, uc, require, encoded = (K[k] for k in ('C', 'F', 'T', 'R', 'E', 'uc', 'require', 'encoded'))
x = A['x']
ARCHIVE = HERE/'comparison.json.xz'
# Main owned, main borrowed, extra owned, extra borrowed.
COPIES = ((0x3be8dd0, 0x3be8ff0, 0x3be94c0, 0x3be97d0),
          (0x2896630, 0x28964b0, 0x2896dc0, 0x2896be0))
BUILDS = ('main', 'borrowed', 'ex8', 'borrowed')
SIZES = (544, 369, 771, 474)
SCOPE = {b: [a for group in COPIES for i, a in enumerate(group) if BUILDS[i] == b] for b in BUILDS}
ALLOWED = {
    0x43bd550: 233, 0x231dc90: 233, 0x3d4f6d0: 713, 0x3d50270: 713, 0x41c6110: 1270,
    0x41a0380: 172, 0x41b0a80: 337, 0x25e7540: 291, 0x25e7c10: 291, 0x25e7670: 713,
    0x25e7940: 713, 0x25e8750: 1184, 0x25e8bf0: 650, 0x226cf70: 172, 0x226f130: 172,
    0x227e5c0: 337, 0x227e960: 337, 0x25eab50: 78, 0x21f3740: 108, 0x21f3630: 270,
}
POINTERS = {0x642c210: 0x21f3740, 0x642c218: 0x21f3630}


def capture(folder, nd, t):
    def extract(directory, node, target, follow=None):
        return F['extract'](directory, node, target, follow, selection=SCOPE, normalize=T['normalize'])

    parent = extract(folder, nd, t)
    calls = E['extract'](folder, parent, nd, t, tracker=dict(T, extract=extract, callee=C['helper']))
    defs = C['Definitions'](folder, 'extra')
    old, = [C['helper'](*pos, n) for pos, (n, names) in defs.positions.items()
            if n == 771 and 'ExtraAgent$GT$9serialize' in names[0]]
    return dict(parent=parent, calls=calls, old=old)


def compare(doc, nd, t):
    parent, calls = doc['parent'], doc['calls']
    matches = parent['matches']
    require(parent['target_sha256'] == uc.SHA256 == A['SHA256'] and
            matches.keys() == {hex(a) for family in COPIES for a in family}, 'agent scope')
    require({v['key'] for v in matches.values()} == parent['functions'].keys() and
            all(F['sha'](encoded(f)) == k for k, f in parent['functions'].items()), 'compiler hashes')
    rows = ['start\tbuild\tbytes\tfixed\traw\tdata\tcalls\tcandidates']
    count = 0
    for family in COPIES:
        for i, a in enumerate(family):
            m = matches[hex(a)]
            f = parent['functions'][m['key']]
            require({s[0] for s in m['sources']} == {BUILDS[i]}, 'specialization')
            stats, data = T['compare'](nd, t, a, f)
            words = [bytes.fromhex(d[1]) for _, _, _, d in f['fields'] if d[0] == 'bytes']
            require(words == ([b'Time'], [b'v', b'Time', b'a'], [b'Time'],
                              [b'n', b'v', b'Time', b'a'])[i], 'keys')
            require(stats['size'] == SIZES[i] and len(data) == len(words) ==
                    int(F['candidates']()[a]['not_recorded']), 'size and inventory')
            if i == 2:
                old = doc['old']
                frame = f['unwind']
                require(old == dict(code=f['code'], fields=[r[:3] for r in f['fields']],
                                    unwind=dict(frame, cfa=frame['cfa']+'00000000')), '16 CGU control')
            copies = len(calls['copies'][m['key']])
            require(copies == (2 if i == 1 else 1), 'borrowed alternatives')
            count += stats['call']
            rows.append('\t'.join(map(str, [hex(a), BUILDS[i], stats['size'], stats['fixed'], stats['raw'],
                                             len(data), stats['call'], copies])))
    edges = E['check'](nd, t, parent, calls, tracker=T, expected=count)
    return {'fields.tsv': '\n'.join(rows)+'\n', 'calls.tsv': edges}


def cases():
    stamp = A['make_ts']
    times = [None, stamp(2024, 2, 29, 12, 0, 5), stamp(2016, 12, 31, 23, 59, 59, 1_123_456_789),
             stamp(1970, 1, 1, 0, 0, 0, 1), stamp(-1, 3, 1, 0, 0, 0, 123_000),
             stamp(10000, 1, 1, 0, 0, 0, 100_000_000)]
    names = [(b'', 0), ('λ'.encode(), 1), (b'\0Q', 1)]
    names.extend((b'x', n) for n in (1, 31, 32, 255, 256, 65535, 65536, 66000))
    for kind in ('main_rmp', 'extra_rmp'):
        for i, (name, n) in enumerate(names[:1] if kind == 'main_rmp' else names):
            for ts in times if i < 2 else [None, times[2]]:
                for flag in (False, True):
                    for cap, prefix in [(0, b''), (2, b'\x00\xff'), (len(name)*n+192, b'\xca')]:
                        addr = ('00'*20, 'ff'*20, bytes(range(20)).hex())[len(prefix)]
                        yield dict(kind=kind, name_hex=name.hex(), name_repeat=n, address=addr, valid_until=ts,
                                   struct_map=flag, prefix_hex=prefix.hex(), initial_cap=cap)


def vector(case, output):
    # Store an exact split around the name, including its node-emitted length prefix.
    ts = case['valid_until']
    raw = [ts[k] for k in ('ymdf', 'secs', 'frac')] if ts else [0, 0, 0]
    name = bytes.fromhex(case['name_hex'])*case['name_repeat']
    first, last = output, b''
    if name:
        pos = len(bytes.fromhex(case['prefix_hex']))+1+2*case['struct_map']
        pos += len(A['model_rmp_str'](name))-len(name)
        first, last = output[:pos], output[pos+len(name):]
        require(first+name+last == output, 'name span')
    return '\t'.join(map(str, [case['kind'], int(case['struct_map']), case['address'], *raw,
                               case['name_hex'] or '-', case['name_repeat'], case['prefix_hex'] or '-',
                               case['initial_cap'], first.hex(), last.hex() or '-']))


def emulate(image):
    require(all(image.exact_fde(a)[1] == a+n for a, n in ALLOWED.items()), 'helper FDEs')
    require(all(image.relative()[a] == dest for a, dest in A['RELATIVE_SLOTS'].items()), 'agent slots')
    rows = ['kind\tmap\taddress\tymdf\tsecs\tfrac\tname\trepeat\tprefix\tcapacity\tbefore\tafter']
    trace = ['entry\tcases\tsteps\tinstructions\tchanged_flag']
    cases_by_entry = {a: [] for family in COPIES for a in family}
    for case in cases():
        want = A['model_case'](case)
        require(want['status'] == 'ok', 'vector domain')
        rows.append(vector(case, bytes.fromhex(want['output_hex'])))
        for family in COPIES:
            start = 0 if case['kind'] == 'main_rmp' else 2
            for entry in family[start:start+2]:
                cases_by_entry[entry].append((case, want))
    seen = set()
    for family in COPIES:
        for i, entry in enumerate(family):
            require(image.exact_fde(entry)[1] == entry+SIZES[i], 'root FDE')
            cmp_addr = entry+(0x2c if i < 2 else 0x39)
            borrowed = bool(i % 2)
            require(A['raw_bytes'](image, cmp_addr, 5) ==
                    bytes([0x41, 0x80, 0x7e, 11 if borrowed else 27, 0]), 'struct-map flag')
            cfg = (entry, borrowed, ALLOWED, POINTERS, 0x231e050)
            visits, steps = set(), 0
            for case, want in cases_by_entry[entry]:
                got, actual, count = A['emulate_case'](image, case, rmp=cfg)
                require(got == want and 0x2eabb50 in actual, f'wire {entry:#x} {case}')
                steps += count
                visits.update(actual)
            case, want = cases_by_entry[entry][0]
            wrong, _, _ = A['emulate_case'](image, case, patches={cmp_addr+4: 1}, rmp=cfg)
            require(wrong != want and wrong['output_hex'].startswith('81'), 'flag control')
            seen.update(visits)
            trace.append(f'{entry:#x}\t{len(cases_by_entry[entry])}\t{steps}\t{len(visits)}\trejected')
    require(ALLOWED.keys() <= seen, 'helper coverage '+str(sorted(map(hex, ALLOWED.keys()-seen))))
    print(len(rows)-1, 'wire vectors', sum(map(len, cases_by_entry.values())), 'paths', len(seen),
          'distinct instruction addresses, 8 flag mutations rejected')
    return {'vectors.tsv': '\n'.join(rows)+'\n', 'execution.tsv': '\n'.join(trace)+'\n'}


if __name__ == '__main__':
    check_manifest()
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(ARCHIVE.read_bytes()))
    if len(sys.argv) == 2:
        require(encoded(capture(Path(sys.argv[1]), nd, t)) == encoded(doc), 'compiler records')
    outputs = compare(doc, nd, t)
    outputs.update(emulate(x.load_image(x.BINARY, uc.SHA256)))
    for name, data in outputs.items():
        require((HERE/name).read_text() == data, name)
