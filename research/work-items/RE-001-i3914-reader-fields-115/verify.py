"""RE-001 #3914. Recover data at unrecorded operands of additional L1 Rust readers."""
from collections import Counter, defaultdict
import csv
import json
import lzma
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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

INVENTORY = HERE.parent / 'RE-001-node115-l1-shared-binary-inventory'
AUDIT = HERE.parent / 'RE-001-node115-five-operand-audit'
READERS = HERE.parent / 'RE-001-i3914-reader-operands-115'
C = runpy.run_path(str(READERS / 'calls.py'))
V = C['V']
uc, R, sha, require = V['uc'], V['R'], V['sha'], V['require']
BUILDS = ('global-votes', 'trading-state', 'p05-second')
PATH = HERE / 'objects.json.xz'


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def candidates():
    earlier = {r['start'] for r in V['source']()}
    with (INVENTORY / 'operands.tsv').open() as f:
        return {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')
                if int(r['start'], 16) not in earlier and
                (int(r['not_recorded']) or int(r['never_compiled']))}


def extract(folder, nd, t, follow=None):
    # Enumerate same-extent, equal fixed code candidates before judging content.
    inputs = candidates()
    functions, hits, rejected = {}, defaultdict(set), []
    for build in BUILDS:
        files = {p.name: p.read_bytes() for p in sorted((folder/(build+'.objects')).glob('*.o'))}
        require(files, 'missing object directory')
        built = R['Built'](files.items())
        frames = {}

        class WithMethods(R['Compiled']):
            def function(self, obj, sym):
                desc = super().function(obj, sym)
                if obj.name not in frames:
                    frames[obj.name] = uc.Object(files[obj.name])
                desc.append(C['helper'](frames[obj.name], sym[3], sym[4], sym[5]))
                return desc

        built.c = WithMethods(built.objs)
        for a, row in inputs.items():
            for obj, sym in built.size[int(row['bytes'])]:
                if not R['same_code'](nd.i, a, *built.spans(obj, sym)):
                    continue
                code, fields = built.function(obj, sym)
                if obj.name not in frames:
                    frames[obj.name] = uc.Object(files[obj.name])
                frame = V['frame'](frames[obj.name].frame(sym[3], sym[4]))
                if frame != V['frame'](t.frame(a)):
                    continue
                for _, _, _, desc in fields:
                    V['normalize'](desc)
                try:
                    _, records = R['place'](nd, a, code, fields, {})
                except SystemExit as exc:
                    if (a == 0x276ab70 and 'VoteTracker' in str(exc) and
                            'SystemNonce' in str(exc)):
                        rejected.append(dict(code=code.hex(), fields=fields, unwind=frame))
                    continue
                if any(r['content'] == R['N'].PATHLINE for r in records):
                    continue
                record = dict(code=code.hex(), fields=fields, unwind=frame)
                key = sha(encoded(record))
                functions[key] = record
                if follow is not None:
                    follow(build, key, frames[obj.name], sym, fields)
                hits[a].add((key, build, V['lib'].short(sym[0])))
    matches = {}
    for a, choices in hits.items():
        keys = {key for key, _, _ in choices}
        require(len(keys) == 1, f'conflicting data or frames {a:#x}')
        matches[hex(a)] = dict(key=keys.pop(), sources=sorted({(b, s) for _, b, s in choices}))
    require(rejected, 'same-code counterexample')
    return dict(target_sha256=uc.SHA256, functions=functions, matches=matches,
                control=min(rejected, key=encoded))


def history():
    seen = defaultdict(dict)
    with lzma.open(AUDIT/'findings.tsv.xz', 'rt') as f:
        for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE):
            seen[r['window']][int(r['field'])] = r['class']
    return seen


def compare_tables(code, fields, placed):
    """One compiler section may hold several tables. A hoisted LEA may precede a loop."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(code, 0))
    require(sum(i.size for i in ins) == len(code), 'short decode')
    start = {i.address for i in ins}
    ends = {i.address+i.size: j for j, i in enumerate(ins)}
    bases = []
    delayed = 0
    for (off, kind, add, desc), row in zip(fields, placed, strict=True):
        if desc[0] != 'table':
            continue
        i = ends[off+4]
        require(kind == 2 and ins[i].mnemonic == 'lea', 'table reference')
        reg = ins[i].op_str.split(',')[0]
        for j in range(i+1, len(ins)-2):
            load, add_ins, jump = ins[j:j+3]
            dest = load.op_str.split(',')[0]
            if (load.mnemonic == 'movsxd' and f'[{reg} + ' in load.op_str and '*4' in load.op_str
                    and add_ins.mnemonic == 'add' and add_ins.op_str == f'{dest}, {reg}'
                    and jump.mnemonic == 'jmp' and jump.op_str == dest):
                break
        else:
            raise ValueError('no table dispatch')
        if j != i+1:
            require(reg == 'r13', 'hoisted table')
            delayed += 1
        bases.append((row['destination'], add+4, desc[1]))
    if not bases:
        return 0, 0
    bases.sort()
    base, delta, entries = bases[0]
    require(delta == 0, 'section start')
    end = base + len(entries)*4
    for (va, delta, suffix), stop in zip(bases, [a for a, _, _ in bases[1:]] + [end]):
        require(va-base == delta and delta % 4 == 0 and va < stop <= end and
                [v+delta for v in entries[delta//4:]] == suffix, 'table placement')
        require(set(suffix[:(stop-va)//4]) <= start, 'case target')
    return len(entries), delayed


def compare(nd, t, a, record):
    fields, code = record['fields'], bytes.fromhex(record['code'])
    require(t.fdes[a]['end'] == a+len(code) and V['frame'](t.frame(a)) == record['unwind'], 'unwind')
    last = 0
    for off, k, add, desc in fields:
        require(k in (2, 4, 9) and (add == -4 or desc[0] == 'table') and
                last <= off <= len(code)-4 and code[off:off+4] == bytes(4), 'relocation')
        last = off+4
    body, placed = R['place'](nd, a, code, fields, {})
    n, hoisted = compare_tables(code, fields, placed)
    total = Counter(size=len(code), fixed=len(code)-4*len(fields), table_entries=n,
                    raw=sum(i == j for i, j in zip(body, code, strict=True)), hoisted=hoisted,
                    sites=len(record['unwind']['sites'] or []))
    data = {}
    for (off, _, _, d), r in zip(fields, placed, strict=True):
        dest = r['destination']
        total[d[0]] += 1
        if d[0] == 'call':
            require(r['content'].startswith('filled:'), 'branch destination')
            continue
        require(r['content'] == R['N'].EQUAL and d[0] in ('table', 'bytes', 'obj'), 'data')
        data[off] = dest
        if d[0] != 'obj':
            continue
        for delta, sub in d[2]:
            addr = nd.i.relative(dest+delta)
            require(addr and sub[0] in ('fn', 'bytes'), 'pointer')
            if sub[0] == 'fn':
                require(len(sub) == 6 and sub[4] and C['compare'](t, addr, sub[5]) == ('match', []),
                        'method')
                total['methods'] += 1
            else:
                total['slices'] += 1
    return total, data


def check(doc, nd, t):
    inputs, past = candidates(), history()
    functions, matches = doc['functions'], doc['matches']
    require(doc['target_sha256'] == uc.SHA256 and len(matches) == 183 and len(functions) == 79,
            'scope')
    require(set(functions) == {m['key'] for m in matches.values()} and
            all(sha(encoded(r)) == key for key, r in functions.items()), 'records')
    result = ['start\tbytes\tobject\tdata\tnot_recorded\tnever_compiled\tbuilds']
    total, old = Counter(), Counter()
    for va, m in sorted(matches.items()):
        a = int(va, 16)
        src = inputs[a]
        stats, data = compare(nd, t, a, functions[m['key']])
        require(int(src['bytes']) == stats['size'], 'size')
        if src['audited'] == 'yes':
            require(data.keys() == past[va].keys(), f'audit offsets {va}')
            old.update(past[va].values())
        else:
            require(len(data) == int(src['not_recorded']), f'inventory fields {va}')
            old['outside audit'] += len(data)
        total.update(stats)
        builds = ','.join(sorted({b for b, _ in m['sources']}))
        result.append('\t'.join(map(str, (va, src['bytes'], m['key'], len(data),
                                           src['not_recorded'], src['never_compiled'], builds))))
    print('node #115', uc.SHA256)
    print(len(matches), 'FDEs', len(functions), 'records', sha(encoded(doc)))
    print(dict(sorted(total.items())))
    print(dict(sorted(old.items())))
    return '\n'.join(result)+'\n'


def controls(doc, nd, t):
    def reject(va, record, cause):
        try:
            compare(nd, t, va, record)
        except (SystemExit, ValueError) as exc:
            require(cause in str(exc), f'wrong rejection: {exc}')
        else:
            raise ValueError(f'accepted {cause}')

    def get(a):
        return doc['functions'][doc['matches'][hex(a)]['key']]

    good, wrong = get(0x276ab70), doc['control']
    require(good['code'] == wrong['code'] and good['unwind'] == wrong['unwind'] and
            bytes.fromhex(wrong['fields'][0][3][1]) == b'VoteTracker' and
            bytes.fromhex(good['fields'][0][3][1]) == b'SystemNonce', 'negative control')
    reject(0x276ab70, wrong, 'differs (bytes)')
    print('0x276ab70 same code and unwind, rejected VoteTracker for SystemNonce')
    short = dict(good, unwind=dict(good['unwind'], range=16))
    reject(0x276ab70, short, 'unwind')
    table = json.loads(encoded(get(0x1813d10)))
    table['fields'][0][3][1][0] += 1
    reject(0x1813d10, table, 'jump table')
    method = json.loads(encoded(get(0x18012a0)))
    fn = next(v for _, _, _, d in method['fields'] if d[0] == 'obj'
              for _, v in d[2] if v[0] == 'fn')
    fn[5]['code'] = 'cc' + fn[5]['code'][2:]
    reject(0x18012a0, method, 'method')
    print('rejected shorter frame, altered case offset and changed vtable target code')


if __name__ == '__main__':
    check_manifest()
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    if sys.argv[1:2] == ['--record']:
        PATH.write_bytes(lzma.compress(encoded(extract(Path(sys.argv[2]), nd, t))))
    doc = json.loads(lzma.decompress(PATH.read_bytes()))
    if len(sys.argv) == 2:
        require(encoded(extract(Path(sys.argv[1]), nd, t)) == encoded(doc), 'fresh extraction')
    rows = check(doc, nd, t)
    controls(doc, nd, t)
    require(rows == (HERE/'results.tsv').read_text(), 'binding list')
