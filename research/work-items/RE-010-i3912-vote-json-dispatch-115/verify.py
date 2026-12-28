"""RE-010 #3912. Check both JSON VoteGlobalAction dispatchers and the shorter settings readers."""
from collections import Counter
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../RE-001-i3914-tracker-modes-115/cases.json', '../RE-001-i3914-tracker-modes-115/objects.json'})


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
PACKETS = HERE.parent
PRIOR = PACKETS / 'RE-001-i3914-tracker-modes-115'
M = runpy.run_path(str(PRIOR / 'verify.py'))
R, C, require, uc = (M[k] for k in ('R', 'C', 'require', 'uc'))
sys.path.insert(0, str(PACKETS / 'RE-010-i3912-action-wire-unwind-records'))
import records

OLD, PEER, Q = 0x2943460, 0x4730610, 0x289be20
MODES = {'kkk': (0x28e59c0, 124), 'mmm': (0x28dcd10, 126)}
CHILD = {'kkk': (0x1e20d90, 0x5fc57c), 'mmm': (0x1e1fa60, 0x5fc38c)}
SHORT = {addr: key for key, (addr, _) in MODES.items()}
KEYS = {OLD: hex(PEER), PEER: hex(PEER), **SHORT}
TAGS = {OLD: 0x5fe344, PEER: 0x7d9b20}


def identify(node, image):
    M['paths'](node.unwind, image)

    def edge(a, at):
        return node.operands(a, node.ends[a])[at][1]

    def names(a, count):
        values = []
        for slot in range(a, a+16*count, 16):
            length, = struct.unpack('<Q', image.read(slot+8, 8))
            values.append(image.read(image.relative(slot), length).decode())
        return values

    def table(a, base, count):
        targets = {i.address for i in node.md.disasm(node.body(a, node.ends[a]), a)}
        indices = struct.unpack(f'<{count}i', image.read(base, count*4))
        require(all(base+o in targets for o in indices), 'jump boundary')
        return [base+o-a for o in indices]

    require(edge(Q, 0x164) == OLD and edge(OLD, 0xe9) == 0x1df0720 and
            edge(0x1df0720, 0xb0) == 0x287e450, 'action path')
    labels = edge(0x287e450, 0x41e)
    keys = names(labels, 114)
    require(labels == 0x643f1a8 and keys == names(M['LABELS'], 114), 'key order')
    for field in [0x15e, 0x181]:
        a, b = (edge(parent, field) for parent in (OLD, PEER))
        require((a, b) == ((0x5fe17c, 0x7d9958) if field == 0x15e else (TAGS[OLD], TAGS[PEER])), 'table')
        rows = table(OLD, a, 114)
        require(rows == table(PEER, b, 114), 'dispatch slots')
        print(hex(a), hex(b), len(rows), 'slots,', len(set(rows)), 'distinct targets')
    require(len(set(rows)) == 114, 'variant count')
    variants = edge(0x1defb40, 0xce)
    require(names(variants, 4) == list('entm'), 'settings')
    for key, (a, tag) in MODES.items():
        selector, first = CHILD[key]
        index, name, arm = M['ARMS'][key][:3]
        require(keys[index] == key and rows[index] == arm and edge(OLD, arm+6) == a, 'child call')
        require(edge(a, 0x8b) == selector and edge(selector, 0xdd) == variants
                and edge(a, 0xea) == 0x1defb40, 'selectors')
        require(edge(a, 0x97) == first and edge(a, 0xfb) == first+20, 'mode tables')
        require(table(a, first, 5) == [0x132, 0xa4, 0x12d, 0x256, 0x11d]
                and table(a, first+20, 5) == [0x108, 0x181, 0x14b, 0x160, 0x13a], 'variants')
        require(all(edge(a, at) == 0x1e3e7c0 for at in [0x10c, 0x14f, 0x185])
                and edge(a, 0x164) == 0x1d77620, 'unit or number')
        print(index, key, name, hex(a), 'outer tag', tag)


def replay(image):
    # The prior Reader has its own runpy namespace. Point its tag checks at
    # these FDEs while retaining exactly the same cursor and error checks.
    cpu = R['Reader'](image)
    cpu.trial.__globals__.update(ACTION=OLD, QUORUM=Q, MODES=MODES)
    cpu.real.update({OLD, Q, *SHORT, 0x1e1fa60, 0x1e20d90, 0x1defb40, 0x1e3e7c0, 0x1d77620,
                     0x287e450, 0x1df0720, 0x29329b0, 0x1e233c0, 0x1ded290, 0x2cf8390,
                     0x1d76380, 0x1d75ea0, 0x1d76760})
    cpu.calls.update(dict.fromkeys([0x1d77b20, 0x1d75420, 0x2cf1360, 0x1d76fd0], R['error']))
    mapping = {PEER: OLD, R['QUORUM']: Q, **{R['MODES'][k][0]: a for a, k in SHORT.items()}}
    counts = Counter()
    for key, address, text, expected, cursor in json.loads((PRIOR / 'cases.json').read_text()):
        if int(address, 16) == R['STATE']:
            continue
        start = mapping[int(address, 16)]
        answer = cpu.trial(key, start, text)
        require(answer == (expected, cursor), (key, hex(start), text, answer))
        counts[key, expected == 'error'] += 1
    require(sum(counts.values()) == 396, 'trials')
    print('trials by key, error', dict(counts))
    for key, (a, _) in MODES.items():
        i = M['ARMS'][key][0]
        slot = TAGS[OLD]+4*i
        other = TAGS[OLD]+4*(210-i)
        cpu.memory.statics[slot] = cpu.memory.read(other, 4)
        try:
            cpu.trial(key, OLD, '{"'+key+'":"e"}')
        except ValueError as exc:
            require(str(exc) == 'mode route or depth', 'wrong error')
        else:
            raise ValueError('wrong action selected')
        del cpu.memory.statics[slot]
        for delta, text in [(0, '"e"'), (20, '{"e":null}')]:
            pos = CHILD[key][1]+delta
            require(cpu.trial(key, a, text)[0].startswith('0 '), 'initial variant')
            cpu.memory.statics[pos] = cpu.memory.read(pos+4, 4)
            require(cpu.trial(key, a, text)[0].startswith('1 '), 'changed variant')
            del cpu.memory.statics[pos]
    print('2 swapped arms and 4 swapped mode slots detected')


# Use the descriptor parser of the L1 review to check the tables, bytes,
# compound data and method pointers behind the code fields.
F = runpy.run_path(str(PACKETS / 'RE-001-i3914-reader-fields-115/verify.py'))
P = F['R']


def extract(node, image, roots):
    rows = {}
    for root, addresses in zip(roots, ((OLD, *SHORT), (PEER,)), strict=True):
        sources = {f.name: f.read_bytes() for f in sorted((Path(root)/'trading-state.objects').glob('*.o'))}
        built = P['Built'](sources.items())
        defs = C['Definitions'](Path(root), 'trading-state')
        frames = {}

        class WithMethods(P['Compiled']):
            def function(self, obj, sym):
                desc = super().function(obj, sym)
                if obj.name not in frames:
                    frames[obj.name] = uc.Object(sources[obj.name])
                desc.append(C['helper'](frames[obj.name], sym[3], sym[4], sym[5]))
                return desc

        built.c = WithMethods(built.objs)
        for a in addresses:
            size = node.ends[a]-a
            expected = M['ARMS'][SHORT[a]][1] if a in SHORT else 'deserialize_enum'
            obj, sym = next((o, s) for o, s in built.size[size] if expected in s[0]
                            and P['same_code'](image, a, *built.spans(o, s)))
            code, fields = built.function(obj, sym)
            o, sec, b = defs.names[sym[0]][0]
            require(o.body(sec, b, size)[0] == code, 'object binding')
            raw = C['helper'](o, sec, b, size)
            require(raw['fields'] == [list(r[:3]) for r in fields], 'fields')
            frame = records.record(o, sym[0], sec, b, a, size-4*len(fields), 'equal', HERE.name)
            refs = {}
            for at, kind, _, desc in fields:
                F['V']['normalize'](desc)
                if kind != 4:
                    continue
                _, idx, _ = o.relocations(sec)[b+at]
                name, ref = defs.resolve(o, idx)
                if a in TAGS and at in (0x418, 0x1668):
                    require(('TrailingStopSettings' if at == 0x418 else 'TwapSettings') in name, 'typed edge')
                if ref is None:
                    require(name == '_Unwind_Resume', 'external')
                    continue
                callee, cs, cb, count = ref
                dest = node.operands(a, node.ends[a])[at][1]
                entry = dict(name=name, size=count)
                if node.ends[dest]-dest == count:
                    entry['body'] = C['helper'](callee, cs, cb, count)
                refs[str(at)] = entry
            rows[hex(a)] = dict(code=code.hex(), fields=fields, unwind=raw['unwind'], frame=frame, refs=refs)
    return dict(target_sha256=uc.SHA256, objects=rows)


def fill(a, code, fields):
    out = bytearray(code)
    for at, add, base in fields:
        struct.pack_into('<i', out, at, base + add - a - at)
    return bytes(out)


def compare(node, nd, doc):
    previous = json.loads((PRIOR / 'objects.json').read_text())
    require(doc['target_sha256'] == previous['target_sha256'] == uc.SHA256, 'digest')
    output = bytearray()
    for a, key in KEYS.items():
        rec = doc['objects'][hex(a)]
        code, fields = bytes.fromhex(rec['code']), rec['fields']
        old = previous['objects'][key]
        require(code.hex() == old['code'] and [list(r[:3]) for r in fields] == old['fields'], 'previous unlinked code')
        require(records.verdict(node, rec['frame']) == 'equal' and rec['frame']['start'] == a, 'frame')
        stats, _ = F['compare'](nd, node.unwind, a, rec)
        ops = node.operands(a, node.ends[a])
        require(len(ops) == len(fields) == (22 if a in SHORT else 179), 'operand count')
        records.close.check_fields(node, a, [dict(offset=i, kind=k) for i, k, _, _ in fields], ops)
        refs = rec['refs']
        require(set(map(int, refs)) == {i for i, (use, dst) in ops.items()
                                       if use == 'call' and dst in node.ends}, 'direct helpers')
        counts = Counter()
        for at, entry in refs.items():
            addr = ops[int(at)][1]
            if entry['size'] != node.ends[addr]-addr:
                require('body' not in entry, 'different extent')
                counts['extent'] += 1
            else:
                require(C['compare'](node.unwind, addr, entry['body']) == ('match', []), 'callee')
                counts['equal'] += 1
        # PC-relative field P is four bytes before the decoded instruction
        # end. For a table suffix, recover the compiler's section base S.
        reloc = [(i, add, ops[i][1]-4-add) for i, _, add, _ in fields]
        placed = fill(a, code, reloc)
        require(placed == node.body(a, node.ends[a]), 'placement')
        for j, (at, add, dest) in enumerate(reloc):
            changed = reloc.copy()
            changed[j] = (at, add+1, dest)
            require(fill(a, code, changed) != placed, 'addend control')
        print(hex(a), 'placed', len(placed), dict(stats), 'direct calls', dict(counts),
              'addend controls', len(reloc), 'exact unwind')
        output += placed
    return bytes(output)


if __name__ == '__main__':
    check_manifest()
    import lzma
    node = records.close.Node()
    image = P['E'].Image()
    print('node #115', uc.SHA256)
    identify(node, image)
    replay(image)
    path = HERE / 'objects.json.xz'
    body = HERE / 'placed.bin'
    if sys.argv[1:2] == ['--write']:
        raw = F['encoded'](extract(node, image, sys.argv[2:]))
        result = compare(node, P['N'].Node(image), json.loads(raw))
        path.write_bytes(lzma.compress(raw))
        body.write_bytes(result)
    else:
        raw = lzma.decompress(path.read_bytes())
        if len(sys.argv) > 1:
            require(F['encoded'](extract(node, image, sys.argv[1:])) == raw, 'rebuild')
        require(compare(node, P['N'].Node(image), json.loads(raw)) == body.read_bytes(), 'placed record')
