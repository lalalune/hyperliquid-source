"""RE-002 #11388. Offline ELF, object and optional source replay. Run at repository root."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tarfile

import capstone

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records, sections, uleb

if not __debug__:
    raise SystemExit('checks require Python without -O')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ITEMS = Path(__file__).resolve().parent.parent
DROP, PUT = 0x2a9a390, 0x2b0b1c0
PEER, GLUE, INSERT = 0x171f2a0, 0x16b6980, 0x171d700
RESULT, MAP, IDLE = 0x2aa47e0, 0x2b77710, 0x2b66ed0
LOCK = ITEMS / 'RE-002-i3929-hyper-fork-tracing-log-census/harness/Cargo.lock'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    import tomllib
    cache = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry/cache'
    checked = set()
    for p in tomllib.loads(LOCK.read_text())['package']:
        if p['name'] not in ('hyper', 'want'):
            continue
        crate = p['name'] + '-' + p['version']
        checked.add(crate)
        archive = next(cache.glob('*/' + crate + '.crate'))
        assert sha(archive.read_bytes()) == p['checksum']
        with tarfile.open(archive, 'r:gz') as tar:
            def read(name):
                return tar.extractfile(crate + '/' + name).read()
            assert tomllib.loads(read('Cargo.toml').decode())['package']['license'] == 'MIT'
            print(crate, 'MIT', p['checksum'], json.loads(read('.cargo_vcs_info.json'))['git']['sha1'])
            if p['name'] == 'hyper':
                files = {'client/pool': [324, 335, 420, 425, 526, 527, 533, 534, 535, 537, 538],
                         'client/client': [690, 692, 694, 719, 720], 'client/conn': [240, 368],
                         'client/dispatch': [63, 117], 'common/exec': [49, 58]}
            else:
                files = {'lib': [150, 152, 263, 306]}
            for file, lines in files.items():
                data = read('src/' + file + '.rs')
                print(file, sha(data), 'lines', lines, sha(b'\n'.join(data.splitlines()[l-1] for l in lines)))


    assert checked == {'hyper-0.14.16', 'want-0.3.2'}


def registry(revs):
    """One shard at a time. Optional local refs use the differences from the clean base."""
    from subprocess import check_output
    def git(*args):
        return check_output(['git', '--no-optional-locks', *args])
    index = 'research/byte-windows.json'
    audit = ITEMS / 'RE-002-i3929-zforks-closure-and-license-audit/zforks_audit.json'
    fork, = (f for f in json.loads(audit.read_bytes())['forks'] if f['fork'] == 'hyper-fork')
    spans = {(int(g['fde_start'], 16), int(g['fde_end'], 16)) for g in fork['unmatched_location_fdes']}
    assert {(DROP, DROP + 1600), (PUT, PUT + 6793)} <= spans
    def select(doc):
        return [(w['start'], w['end']) for w in doc['windows'] if w['target'] == 'node115'
                and any(w['start'] < end and start < w['end'] for start, end in spans)]
    root = json.loads(Path(index).read_bytes())
    cache = {s: select(json.loads(Path(s).read_bytes())) for s in root['shards']}
    for rev in ['working-tree'] + revs:
        changes = set()
        if rev != 'working-tree':
            assert len(rev) == 40 and all(c in '0123456789abcdef' for c in rev)
            changes = set(git('diff', '--name-only', rev, '--', index, 'research/byte-windows').decode().splitlines())
            root = json.loads(git('show', rev + ':' + index))
        hits = select(root)
        for s in root['shards']:
            hits.extend(select(json.loads(git('show', rev + ':' + s))) if s in changes else cache[s])
        print(rev, 'old Hyper gaps', len(spans), 'exact spans', len(spans.intersection(hits)),
              'other overlaps', len(set(hits) - spans))
        for a, n in [(DROP, 1600), (PUT, 6793)]:
            overlap = [(l, r) for l, r in hits if l < a+n and a < r]
            print(hex(a), 'registry intersections', overlap)


if sys.argv[1:2] == ['--sources']:
    sys.exit(sources())
if sys.argv[1:2] == ['--registry']:
    sys.exit(registry(sys.argv[2:]))
assert len(sys.argv) == 1
node = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(node) == SHA
secs = sections(node)
sec = {s['name']: s for s in secs}
out = dict(target_sha256=SHA, frames={}, controls=[], comparisons={}, locations={}, vtables={},
           new_qualified_frames=0, candidates=2)


def read(name, va, n):
    s = sec[name]
    off = va - s['address']
    assert 0 <= off <= s['size'] - n
    pos = s['offset'] + off
    return node[pos:pos+n]


def code(va, n):
    return read('.text', va, n)


def reject(label, predicate, *args):
    assert not predicate(*args), label
    out['controls'].append(label)


def target(data, pc):
    return pc + len(data) + int.from_bytes(data[-1:] if len(data) == 2 else data[-4:], 'little', signed=True)


def dest(pc):
    return target(ins[pc].bytes, pc)


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {}
fde = {}
focus = {DROP: 1600, PUT: 6793, PEER: 1335, GLUE: 243, INSERT: 5618, RESULT: 201,
         MAP: 477, IDLE: 1563, 0x2ab3ea0: 11, 0x2b73810: 254, 0x173b9b0: 235,
         0x2a9bad0: 240, 0x172f530: 247, 0x2ac2e60: 195, 0x1723760: 2226}
for r in eh_frame_records(node, secs)[1]:
    a = r['start']
    if a not in focus:
        continue
    n = focus[a]
    assert a not in fde and r['end'] == a+n
    fde[a] = r
    body = code(a, n)
    decoded = list(md.disasm(body, a))
    assert sum(i.size for i in decoded) == n
    ins.update({i.address: i for i in decoded})
    out['frames'][hex(a)] = {**{k: hex(v) if v else None for k, v in r.items()},
                              'sha256': sha(body), 'instructions': len(decoded)}
assert fde.keys() == focus.keys()
rel = sec['.rela.dyn']
relative = {p: v for p, t, v in struct.iter_unpack('<QQq', read('.rela.dyn', rel['address'], rel['size'])) if t == 8}


def matches(raw, obj, fields):
    return len(raw) == len(obj) and all(x == y or i in fields for i, (x, y) in enumerate(zip(raw, obj)))


def compare(a, packet, filename='census', group='records'):
    path = ITEMS / ('RE-002-' + packet)
    evidence = (path / (filename + '.json')).read_bytes()
    doc = json.loads(evidence)
    assert doc['target_sha256'] == SHA
    row, = (x for x in doc[group] if x['start'] == a)
    pos, n = row['source_offset'], focus[a]
    assert row['end'] == a + n
    obj = (path / 'bodies.bin').read_bytes()[pos:pos+n]
    raw = code(a, n)
    assert sha(obj) == row['source_body_sha256'] and sha(raw) == row['target_body_sha256']
    fields = set()
    for q in row['relocations']:
        off = q['offset']
        assert q['kind'] in (2, 4, 9) and q.get('width', 4) == 4 and 0 <= off <= n-4
        assert q['addend'] in (-4, -5) and fields.isdisjoint(range(off, off+4))
        fields.update(range(off, off+4))
    assert matches(raw, obj, fields)
    diffs = [i for i in range(n) if obj[i] != raw[i]]
    assert n - len(diffs) == row['raw_equal_bytes']
    out['comparisons'][hex(a)] = dict(packet=path.name, record_sha256=sha(evidence), offset=pos,
        source_sha256=sha(obj), symbol=row.get('symbol', row.get('source_symbol')),
        size=n, raw_equal=n-len(diffs), fixed_equal=n-len(fields), fields=len(fields)//4,
        unequal_offsets=diffs)
    return row, obj, fields


result, obj, mask = compare(RESULT, 'hyper-executor-spawn', 'records', 'helpers')
compare(MAP, 'node115-part-vendored-crates-13-hyper-client-map')
compare(PEER, 'i3929-hyper-fork-tracing-log-census')
compare(GLUE, 'node115-harness-rematch-05')
put, _, _ = compare(INSERT, 'node115-hyper-fork-vendored-lock', 'records')
compare(IDLE, 'i3929-hyper-fork-tls-tracing-log-census')
for src, dst in [(GLUE, DROP), (PEER, DROP), (INSERT, PUT)]:
    assert focus[src] != focus[dst]
    out['comparisons'][hex(src)]['extent_mismatch_against'] = hex(dst)
q, = (q for q in result['relocations'] if q['offset'] == 126)
assert q['kind'] == 4 and q['addend'] == -4 and '120drop_in_place$LT$hyper..client..pool..Pooled' in q['symbol']
assert 'PoolClient$LT$hyper..body..body..Body' in q['symbol'] and int(q['destination'], 16) == DROP
out['caller_field'] = q
exec_ref, = (r for r in put['relocations'] if r['offset'] == 0x1118)
assert exec_ref['kind'] == 4 and put['symbols'][exec_ref['symbol']].endswith('Exec7execute')
out['executor_field'] = dict(**exec_ref, name=put['symbols'][exec_ref['symbol']])


def flip(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]


def edge(b, pc, expected):
    return target(b, pc) == expected


# Resolve the operand separately even where object comparison masks it.
edges = {0x2aa485d: DROP, 0x2ab3ea4: DROP, 0x2b7386e: DROP, 0x2b77881: DROP,
         0x2b778c6: DROP, 0x2b778da: DROP, 0x16b6988: PEER, 0x171f662: INSERT,
         0x171e817: 0x173b9b0, 0x2a9a763: PUT, 0x2b0c551: 0x2a9bad0,
         0x2a9a901: 0x2ab1c70, 0x2a9a91e: 0x2aa4130, 0x2a9a9ae: 0x2ac4ff0,
         0x2a9a9b7: 0x2aa8830, 0x2a9a9bf: 0x63f0a50}
for off in (0x435, 0x443, 0x608, 0x616):
    edges[DROP+off] = 0x2ac2e60
for pc, to in edges.items():
    assert ins[pc].mnemonic in ('call', 'jmp', 'jne') and ins[pc].op_str == hex(to) and dest(pc) == to
    reject('redirect ' + hex(pc), edge, flip(bytes(ins[pc].bytes), ins[pc].size-4), pc, to)
raw = code(RESULT, 201)
assert matches(flip(raw, 126), obj, mask)
reject('caller fixed byte', matches, flip(raw, 125), obj, mask)
reject('caller short', matches, raw[:-1], obj, mask)
reject('caller missing relocation', matches, raw, obj, mask - {126})
reject('shifted caller', matches, code(RESULT+1, 201), obj, mask)

# Only same-size literal runs, no implied alignment of the different full extents.
for offset, other, length in [(0x5c, PEER+0x5c, 32), (0x39d, PEER+0x38c, 33),
                              (0x473, GLUE+0x41, 31)]:
    assert code(DROP+offset, length) == code(other, length)
    out.setdefault('peer_runs', []).append([hex(DROP+offset), hex(other), length])
assert all(ins[DROP+k].mnemonic == 'je' for k in (0x1e,0x149,0x42e,0x601,0x611))
assert ins[DROP+0x86].mnemonic == 'jne'
assert dest(DROP+0x1e) == DROP+0x448 and dest(DROP+0x86) == DROP+0x430
assert dest(DROP+0x149) == DROP+0x430 and dest(DROP+0x42e) == DROP+0x43a
assert dest(DROP+0x601) == DROP+0x60d and dest(DROP+0x611) == DROP+0x61b
# Two branches in the longer shared tail have different short displacements.
tail, ref = code(DROP+0x473, 45), code(GLUE+0x41, 45)
diff = [i for i in range(45) if tail[i] != ref[i]]
assert diff == [32, 39]
out['tail_control'] = dict(target=tail.hex(), peer=ref.hex(), mismatch_offsets=diff)


def instruction(raw, pc, expected):
    decoded = list(md.disasm(raw, pc))
    return len(decoded) == 1 and decoded[0].size == len(raw) and (
        decoded[0].mnemonic + ' ' + decoded[0].op_str == expected)


for pc, expected in {0x2a9a3a8:'mov byte ptr [rdi + 0x59], 2', 0x2a9a410:'cmove edx, ecx',
                     0x2a9a3f7:'cmp rax, 3', 0x2a9a400:'cmp rax, 1', 0x2a9a407:'cmp byte ptr [rsp + 0x70], 2',
                     0x2b73815:'cmp byte ptr [rdi + 0x68], 2', 0x2b73873:'mov byte ptr [rbx + 0x68], 2',
                     0x2a9a453:'lock cmpxchg qword ptr [r14], rcx', 0x2a9a46a:'lock cmpxchg dword ptr [r14 + 0x10], ecx',
                     0x2a9a6bd:'mov r15b, 1', 0x2a9a74e:'xor r15d, r15d', 0x2a9a906:'mov r15b, 1',
                     0x2a9a98e:'test r15b, r15b', 0x2a9a99d:'cmp byte ptr [rbx + 0x59], 2',
                     0x2b0c3d5:'mov edi, 0x30', 0x2b0c42a:'call qword ptr [r15 + 0x18]'}.items():
    raw = bytes(ins[pc].bytes)
    assert instruction(raw, pc, expected)
    reject('operand ' + hex(pc), instruction, flip(raw, len(raw)-1), pc, expected)


def location(slot, filename, line, col):
    p = relative[slot]
    size, l, c = struct.unpack('<QII', read('.data.rel.ro', slot+8, 16))
    path = read('.rodata', p, size)
    suffix = b'z_forks/hyper-fork/src/' + filename.encode()
    assert path == suffix and (l, c) == (line, col)
    out['locations'][hex(slot)] = [hex(p), size, suffix.decode(), l, c]


for pc, line, col in [(0x2a9a897,538,17), (0x171f718,538,17), (0x2b0c325,420,23),
                      (0x2b0c593,335,49), (0x2b0c5f0,358,17), (0x2b0c65a,329,9),
                      (0x2b0c66a,388,21), (0x2b0c696,326,13), (0x2b0c6ce,376,21),
                      (0x2b0c6d7,372,25), (0x171e79f,420,23), (0x171e89f,335,49)]:
    assert ins[pc].mnemonic == 'lea'
    location(dest(pc), 'client/pool.rs', line, col)
location(dest(0x2b0c575), 'common/exec.rs', 46, 21)
for table, size, drop, poll in [(0x6449200,112,0x2ab3ea0,0x2b73810),
                                (0x64491e0,48,0x2a9bad0,IDLE), (0x640e0e8,48,0x172f530,0x1723760)]:
    assert table+8 not in relative and table+16 not in relative
    assert struct.unpack('<QQ', read('.data.rel.ro', table+8, 16)) == (size, 8)
    assert (relative[table], relative[table+24]) == (drop, poll)
    out['vtables'][hex(table)] = [hex(drop), size, 8, hex(poll)]
assert dest(0x2b0c41b) == 0x64491e0 and dest(0x173ba1e) == 0x640e0e8
reject('swap idle vtables', edge, ins[0x2b0c41b].bytes, 0x2b0c41b, 0x640e0e8)


def sites(a):
    # LSDA with omitted LPStart, indirect PC-relative type table, ULEB call sites.
    b = read('.gcc_except_table', fde[a]['lsda'], 256)
    assert b[:2] == b'\xff\x9b'
    _, pos = uleb(b, 2, len(b))
    assert b[pos] == 1
    size, pos = uleb(b, pos+1, len(b))
    end = pos + size
    rows = []
    while pos < end:
        lo, pos = uleb(b, pos, end)
        n, pos = uleb(b, pos, end)
        pad, pos = uleb(b, pos, end)
        action, pos = uleb(b, pos, end)
        assert lo+n <= focus[a] and (not pad or (pad < focus[a] and a+pad in ins))
        rows.append((lo, lo+n, pad, action))
    assert pos == end and all(x[1] <= y[0] for x,y in zip(rows, rows[1:]))
    out['frames'][hex(a)].update(lsda_prefix=b[:end].hex(), sites=rows)
    return rows


def landing(rows, offset, pad):
    return [(p, act) for lo, hi, p, act in rows if lo <= offset < hi] == [(pad, 0)]


for start, pairs in [(DROP, [(0x330,0x581),(0x352,0x547),(0x397,0x55f),(0x3d3,0x581),
                             (0x435,0x5b4),(0x443,0x5af),(0x460,0x5b9),(0x483,0x5e7)]),
                     (PEER, [(0x31d,0x4ed),(0x33f,0x4b3),(0x386,0x4cb),(0x3c2,0x4ed)])]:
    rows = sites(start)
    for off, pad in pairs:
        assert ins[start+off].mnemonic == 'call' and landing(rows, off, pad)
        reject('wrong pad ' + hex(start+off), landing, rows, off, pad+1)
    reject('exclusive end ' + hex(start), landing, rows, pairs[3][0]+5, pairs[3][1])

# Check the primary unwind paths to the saved-value test. Explore both strong
# count exits. Calls are assumed to return normally and preserve r15.
def cleanup(pad, flag):
    paths = []
    todo = [(DROP+pad, flag, [])]
    while todo:
        pc, value, calls = todo.pop()
        while pc != DROP+0x5fe:
            i = ins[pc]
            assert DROP+0x547 <= pc <= DROP+0x5ad
            if i.op_str.startswith('r15'):
                assert (i.mnemonic, i.op_str) == ('mov', 'r15b, 1')
                value = 1
            if i.mnemonic == 'call':
                calls = calls + [hex(pc)]
            if i.mnemonic == 'jne':
                assert pc == DROP+0x5a0
                todo.append((dest(pc), value, calls))
            pc = dest(pc) if i.mnemonic == 'jmp' else pc+i.size
        assert '0x2a9a91e' in calls
        paths.append([calls, value])
    return paths


out['unwind_to_saved_value_test'] = {}
for off, write, expected in [(0x330,0x32d,1), (0x352,None,1), (0x397,None,1), (0x3d3,0x3be,0)]:
    # The two indirect clone pads set the byte themselves. At the shared pad
    # recover it from the last straight-line assignment before each call.
    flag = None
    if write is not None:
        setter = ins[DROP+write]
        flag = {('mov','r15b, 1'): 1, ('xor','r15d, r15d'): 0}[setter.mnemonic, setter.op_str]
        assert all(i.mnemonic == 'lea' and 'r15' not in i.op_str
                   for pc, i in ins.items() if DROP+write < pc < DROP+off)
    pad, = (p for lo, hi, p, act in out['frames'][hex(DROP)]['sites'] if lo <= off < hi)
    paths = cleanup(pad, flag)
    assert len(paths) == 2 and all(v == expected for calls, v in paths)
    out['unwind_to_saved_value_test'][hex(DROP+off)] = paths

# Raw, original-VA observations. Keep the main frame complete, other slices focused.
ranges = [(DROP, DROP+1600), (0x2aa47e8,0x2aa47ee), (0x2aa4852,0x2aa4862),
          (0x2ab3ea0,0x2ab3eab), (0x2b73815,0x2b7382e), (0x2b73865,0x2b73877),
          (0x2b77872,0x2b7788a), (0x2b778bc,0x2b778df), (0x2b0c3a1,0x2b0c42e),
          (0x171f2fc,0x171f327), (0x16b69c1,0x16b69f0), (0x171f743,0x171f7d1), (0x171f662,0x171f667), (0x173ba1e,0x173ba33)]
out['instructions'] = [f'{pc:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
                       for pc,i in sorted(ins.items()) if pc in edges or
                       any(lo <= pc < hi for lo,hi in ranges) or
                       (i.mnemonic == 'lea' and 'rip' in i.op_str and hex(dest(pc)) in out['locations'])]
print(json.dumps(out, indent=1))
