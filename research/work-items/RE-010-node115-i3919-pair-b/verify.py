"""RE-010 #3919. Compare the two AbstractionKind JSON switch objects, static only."""
from bisect import bisect_left
from itertools import combinations
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import iter_unpack, pack, unpack_from
import subprocess
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import parse_cie
from unwind_compare_115 import Object

if not __debug__:
    raise SystemExit('Assertions required')
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
starts = (0x23c6720, 0x3bdd5e0)
shard = Path('research/byte-windows/fp-exchange.json')
assert str(shard) in json.loads(Path('research/byte-windows.json').read_bytes())['shards']
rows = json.loads(shard.read_bytes())['windows']
image = node.read_bytes()
assert sha256(image).hexdigest() == digest
sec = {s['name']: s for s in sections(image)}
obj = Object(Path(sys.argv[1]).read_bytes())


def read(name, va, n):
    s = sec[name]
    off = va - s['address']
    assert 0 <= off <= s['size'] - n
    pos = s['offset'] + off
    return image[pos:pos+n]


def section(name):
    s = sec[name]
    return read(name, s['address'], s['size'])


def frame(pc):
    # Use the header only to locate the record, then decode the FDE and CIE.
    hdr = section('.eh_frame_hdr')
    base = sec['.eh_frame_hdr']['address']
    assert hdr[:4] == bytes.fromhex('011b033b')
    count, = unpack_from('<I', hdr, 8)
    i = bisect_left(range(count), pc-base, key=lambda j: unpack_from('<i', hdr, 12+8*j)[0])
    key, rel = unpack_from('<ii', hdr, 12+8*i)
    assert key + base == pc
    va = base + rel
    def record(addr):
        size, = unpack_from('<I', read('.eh_frame', addr, 4))
        return read('.eh_frame', addr, size+4)
    fde = record(va)
    back, delta, size = unpack_from('<IiI', fde, 4)
    cie = va + 4 - back
    raw = record(cie)
    info = parse_cie(raw, 0, 8, len(raw), cie, 0)
    assert info['augmentation'] == 'zR' and info['fde_encoding'] == 0x1b
    assert va + 8 + delta == pc and fde[16] == 0 and size
    return va, fde, cie, raw, size


def boundaries(pc, n):
    dump = subprocess.check_output(['objdump', '-dw', '-Mintel', f'--start-address={pc}',
                                    f'--stop-address={pc+n}', node], text=True)
    assert '(bad)' not in dump
    return {int(x, 16) for x in re.findall(r'^\s*([0-9a-f]+):\s', dump, re.M)}


def validate_table(pc, addr, data, insns):
    def matches(base, blob):
        return [base+d-pc for d, in iter_unpack('<i', blob)] == arms

    assert matches(addr, data)
    for i in range(8*len(data)):
        changed = bytearray(data)
        changed[i//8] ^= 1 << (i%8)
        assert not matches(addr, changed)
    swaps = 0
    for i, j in combinations(range(20), 2):
        if arms[i] == arms[j]:
            continue
        words = list(unpack_from('<20i', data))
        words[i], words[j] = words[j], words[i]
        assert all(addr+d in insns for d in words)
        assert not matches(addr, pack('<20i', *words))
        swaps += 1
    for shift in (-4, 4):
        assert not matches(addr+shift, read('.rodata', addr+shift, 80))
    assert not matches(addr, data[:-4])
    return dict(bit_flips=len(data)*8, valid_arm_swaps=swaps, shifted_bases=2, truncated=1)


def symbol(rel):
    kind, index, addend = rel
    _, _, sh, value, _ = obj.syms[index]
    return sh, value, addend


def archive(row, body):
    src = row['source']
    assert src['body_sha256'] == sha256(body).hexdigest()
    assert Path(src['path']).read_bytes()[src['offset']:src['offset']+len(body)] == body


# Require a full function section and its own 20-cell read-only input.
(names, code, offset, size), = [f for f in obj.functions()
                               if '16abstraction_kind14visit_str_json' in f[0][0]]
body = obj.section(code)
assert offset == 0 and size == len(body) == 319
rels = sorted(obj.relocations(code).items())
assert [(r[0], r[2]) for _, r in rels] == [(2, -4)] * 6 + [(4, -4)]
field, first = rels[0]
table, value, _ = symbol(first)
assert not value and obj.section_name(table) == '.rodata.' + names[0]
assert obj.section(table) == bytes(80) and obj.sh[table][8] == 4
cells = sorted(obj.relocations(table).items())
assert [off for off, _ in cells] == list(range(0, 80, 4))
assert all(r[0] == 2 and symbol(r)[:2] == (code, 0) for _, r in cells)
arms = [r[2] - off for off, r in cells]  # S + A - (table + off), added to table base

# Find matching placements using only .rodata and each known function start.
ro = section('.rodata')
ro_base = sec['.rodata']['address']
hits = {pc: [] for pc in starts}
first_dest = {pc + arms[0]: pc for pc in starts}
for i, (word,) in enumerate(iter_unpack('<i', ro)):
    address = ro_base + 4*i
    pc = first_dest.get(address + word)
    if pc is not None and ro[4*i:4*i+80] == pack('<20i', *(pc + a - address for a in arms)):
        hits[pc].append(address)

# Locate the compiler FDE by its PC32 relocation. No LSDA or personality here.
eh, = [i for i in obj.rela if obj.section_name(i) == '.eh_frame']
at, = [at for at, r in obj.relocations(eh).items() if r[0] == 2 and symbol(r) == (code, 0, 0)]
frames = obj.section(eh)
length, back = unpack_from('<II', frames, at-8)
local_fde = frames[at-8:at-4+length]
ci = at-4-back
local_cie = frames[ci:ci+4+unpack_from('<I', frames, ci)[0]]
assert local_fde[8:12] == bytes(4)
array, value, _ = symbol(rels[5][1])
slices = obj.section(array)
assert value == 0 and len(slices) == 112 and obj.section_name(array).startswith('.data.rel.ro.')
strings = {}
for off, r in sorted(obj.relocations(array).items()):
    sh, val, add = symbol(r)
    n, = unpack_from('<Q', slices, off+8)
    text = obj.section(sh)[val+add:val+add+n]
    assert r[0] == 1 and len(text) == n and obj.section_name(sh).startswith('.rodata')
    strings[off] = text
assert list(strings) == list(range(0, 112, 16))
calls = json.loads(Path('research/work-items/RE-001-node115-abstraction-call-arguments/records.json').read_bytes())
assert calls['target_sha256'] == digest
records, constants, payload = [], {}, bytearray()
for pc in starts:
    addr, = hits[pc]
    row, = [r for r in rows if r['start'] == pc]
    assert row['target'] == 'node115' and row['component'] == 'exchange' and 'dependency' not in row
    fva, fde, cie, cie_raw, n = frame(pc)
    assert size == n == row['end'] - pc
    placed = local_fde[:4] + pack('<Ii', fva+4-cie, pc-fva-8) + local_fde[12:]
    assert cie_raw == local_cie and placed == fde
    actual = read('.text', pc, size)
    archive(row['prior_candidate'], body)
    archive(row, actual)
    assert sha256(actual).hexdigest() == row['target_body_sha256']
    insns = boundaries(pc, n)
    assert all(pc+a in insns for a in arms)
    incoming = []
    for c in calls['calls']:
        if c['visitor_entry'] != pc:
            continue
        caller, site = c['fde_start'], c['site']
        cf, _, _, _, extent = frame(caller)
        assert caller+extent == c['fde_end'] and site in boundaries(caller, extent)
        raw = read('.text', site, 5)
        assert raw == b'\xe8' + pack('<i', pc-site-5)
        incoming.append([hex(caller), hex(cf), hex(site), raw.hex()])
    assert len(incoming) == 2
    # Recover data references from the consumer. Mask only the helper call after binding data.
    refs = {off: pc+off+4+unpack_from('<i', actual, off)[0] for off, _ in rels}
    assert field-3+pc in insns and refs[field] == addr
    assert actual[field-3:field] == bytes.fromhex('488d3d')
    assert actual[field+4:field+13] == bytes.fromhex('48630c8f4801f9ffe1')
    for off, r in rels[1:5]:
        sh, v, _ = symbol(r)
        chunk = obj.section(sh)[v:v+16]
        assert obj.section_name(sh) == '.rodata.cst16' and len(chunk) == 16
        assert read('.rodata', refs[off], 16) == chunk
        constants[hex(refs[off])] = chunk.hex()
    pool = refs[rels[5][0]]
    assert read('.data.rel.ro', pool, 112) == slices
    dyn = [(va, info, add) for va, info, add in iter_unpack('<QQq', section('.rela.dyn'))
           if pool <= va < pool+112]
    assert [(va-pool, info) for va, info, _ in dyn] == [(off, 8) for off in strings]
    def names_match(pointers):
        return all(read('.rodata', ptr, len(name)) == name
                   for ptr, name in zip(pointers, strings.values(), strict=True))

    pointers = [add for _, _, add in dyn]
    assert names_match(pointers)
    for i, j in [(0, 1), (4, 5)]:  # equal lengths preserve all 112 on-disk array bytes
        wrong = pointers.copy()
        wrong[i], wrong[j] = wrong[j], wrong[i]
        assert len(strings[i*16]) == len(strings[j*16]) and not names_match(wrong)
    linked = bytearray(body)
    for off, _ in rels[:-1]:
        linked[off:off+4] = pack('<i', refs[off]-pc-off-4)
    call = rels[-1][0]
    assert body[call-1] == 0xe8 and linked[:call] == actual[:call] and linked[call+4:] == actual[call+4:]
    wanted = pack('<20i', *(pc + r[2] - (addr+off) for off, r in cells))
    observed = read('.rodata', addr, 80)
    assert wanted == observed
    controls = validate_table(pc, addr, observed, insns)
    controls['same_length_name_swaps'] = 2
    payload.extend(wanted)
    records.append(dict(id=row['id'], pc=hex(pc), end=hex(pc+n), callers=incoming,
                        fde_va=hex(fva), fde=fde.hex(), cie_va=hex(cie),
                        unplaced_equal=sum(a == b for a, b in zip(body, actual)),
                        refs={hex(k):hex(v) for k,v in refs.items()}, lea=actual[field-3:field+4].hex(),
                        unique_table=hex(addr), linked=wanted.hex(), observed=observed.hex(),
                        table_sha256=sha256(wanted).hexdigest(), rejected=controls,
                        payload_offset=len(payload)-80,
                        rela_dyn=[[hex(va), info, hex(add)] for va, info, add in dyn]))
assert len(constants) == 4 and len(payload) == 160
assert records[0]['linked'] != records[1]['observed']

# Test overlap by interval, including other owners, one data shard at a time.
ranges = [(a, 80) for pc in starts for a in hits[pc]]
ranges += [(int(a, 16), 16) for a in constants]
ranges += [(int(r['rela_dyn'][0][0], 16), 112) for r in records]
assert all(a+n <= b for (a,n), (b,_) in zip(sorted(ranges), sorted(ranges)[1:]))
base_commit = 'c46f43fc0e5afb0a7209083e0039c82aabd73194'
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
tables = {int(r['unique_table'], 16): r for r in records}


def check_registry(load, historical):
    registry = load('research/data-windows.json')
    assert registry['targets']['node115']['sha256'] == digest
    registered = set()
    for path in [None, *registry['shards']]:
        for r in (load(path) if path else registry)['data_windows']:
            if r['target'] != 'node115':
                continue
            lo = r['address']
            if all(lo + r['size'] <= a or a+n <= lo for a,n in ranges):
                continue
            assert not historical and lo in tables and lo not in registered, (path, r['id'])
            t = tables[lo]
            assert r['section'] == '.rodata' and r['size'] == 80
            assert r['component'] == 'exchange' and not r.get('dependency')
            assert r['evidence'] == str(packet/'records.json') and r['relocations'] is None
            assert r['target_body_sha256'] == t['table_sha256']
            src = r['source']
            assert src['path'] == str(packet/'tables.bin') and src['encoding'] == 'binary'
            assert src['offset'] == t['payload_offset'] and src.get('length', 80) == 80
            assert src['body_sha256'] == t['table_sha256']
            registered.add(lo)


# Preserve the original zero-overlap result even after either table is registered.
with subprocess.Popen(['git', '--no-lazy-fetch', 'cat-file', '--batch'],
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as git:
    def historical_json(path):
        git.stdin.write(f'{base_commit}:{path}\n'.encode())
        git.stdin.flush()
        header = git.stdout.readline().split()
        assert len(header) == 3 and header[1] == b'blob', (base_commit, path)
        data = git.stdout.read(int(header[2]))
        assert git.stdout.read(1) == b'\n'
        return json.loads(data)

    check_registry(historical_json, True)
    git.stdin.close()
    assert git.wait() == 0
check_registry(lambda path: json.loads(Path(path).read_bytes()), False)

Path(sys.argv[2]).write_bytes(payload)
print(json.dumps(dict(
    work_item='RE-010-node115-i3919-pair-b', sha256=digest, component='exchange',
    source_sha256={str(p):sha256(p.read_bytes()).hexdigest() for p in sorted(
        Path('src/node115-first-party-byte-census/src').glob('*.rs'))},
    object_sha256=sha256(obj.data).hexdigest(), symbol=names[0], text=body.hex(),
    text_rela=rels, table_input=obj.section(table).hex(), table_rela=cells,
    arm_offsets=arms, cie=local_cie.hex(), fde_input=local_fde.hex(), fde_pc32=hex(at),
    array_input=slices.hex(), array_rela=sorted(obj.relocations(array).items()),
    names=[s.decode() for s in strings.values()], constants=constants, records=records,
    result=dict(table_cells=len(cells)*len(records), table_bytes_equal=len(payload),
                table_bytes=len(obj.section(table))*len(records), table_sha256=sha256(payload).hexdigest(),
                distinct_constant_bytes=len(constants)*16, array_bytes=len(slices)*len(records),
                relative_slots=sum(len(r['rela_dyn']) for r in records),
                overlapping_data_windows=0, rejected_cross_copy_substitutions=1)), indent=2, sort_keys=True))
