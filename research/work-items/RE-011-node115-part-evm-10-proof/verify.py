"""Static RE-011 SSTORE placement check. Run from repository root."""
import hashlib
import io
import json
import struct
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DW = Path('research/work-items/RE-002-i3929-dep-coverage-wave4')
HASH = lambda data: hashlib.sha256(data).hexdigest()
if not __debug__:
    raise RuntimeError('run without -O')
binary = Path('artifacts/node/115/hl-node').read_bytes()
if HASH(binary) != SHA:
    raise ValueError('wrong #115 input')
print('node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(io.BytesIO(binary))
sec = elf.get_section_by_name
text = sec('.text')
eh = sec('.eh_frame')
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh['sh_addr'],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
index = {}
for row in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    a, b, _, _, f, *_ = row.split('\t')
    index[int(a, 16)] = int(b, 16), int(f, 16)


def decode(start):
    end, addr = index[start]
    fde = frames._parse_entry_at(addr - eh['sh_addr'])
    assert fde['initial_location'] == start and fde['address_range'] == end - start
    assert text['sh_addr'] <= start < end <= text['sh_addr'] + text.data_size
    offset = start - text['sh_addr'] + text['sh_offset']
    body = binary[offset:offset + end - start]
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in starts
    print(f'fde {addr:x} {start:x}..{end:x} instructions={len(ins)}')
    return body, ins


def rip(i):
    assert i.operands[-1].mem.base == X86_REG_RIP
    return i.address + i.size + i.disp


def show(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


relative = {a: v for a, t, v in struct.iter_unpack('<QQq', sec('.rela.dyn').data()) if t == 8}
ro = sec('.rodata')
suffix = b'/revm-context-interface/src/cfg/gas_params.rs'
path_end = ro['sh_addr'] + ro.data().index(suffix) + len(suffix)
data = sec('.data.rel.ro')
buf = data.data()
locations = {}
for a, v in relative.items():
    if data['sh_addr'] <= a <= data['sh_addr'] + len(buf) - 24 and 0 < path_end - v < 256:
        p, n, line, col = struct.unpack_from('<QQII', buf, a - data['sh_addr'])
        if not p and n == path_end - v and n >= len(suffix):
            locations[a] = (v, n, line, col)

# A disjoint line-424 reference in each of two other interpreter functions.
anchors = []
for start in (0x2991290, 0x2991cc0):
    _, ins = decode(start)
    anchor, = [i for i in ins if i.mnemonic == 'lea' and i.operands[-1].mem.base == X86_REG_RIP
               and locations.get(rip(i), ())[2:] == (424, 13)]
    show(anchor)
    anchors.append(rip(anchor))
assert anchors[0] == anchors[1]
anchor = anchors[0]
# Use each other candidate as a possible peer. Only the one referenced by
# the published Wave 4 pair is used for the relative data layout.
candidates = [a for a in locations if locations[a] == locations[anchor]]
print('line424', [hex(a) for a in candidates], 'selected', hex(anchor))
assert len(candidates) == 3
windows = {w['start']: w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
census = json.loads((DW / 'census.json').read_bytes())
objects = (DW / 'bodies.bin').read_bytes()
assert HASH(objects) == census['bodies_sha256']
strict = Path('research/work-items/RE-001-node115-exact-copy-registration')
registered = {r['start']: r for r in json.loads((strict / 'strict.json').read_bytes())['records']}
copies = (strict / 'placed-strict.bin').read_bytes()
peer_bases = set()
plan = []
for peer, name in [(0x433c830, 'sstore_refund'), (0x433cac0, 'sstore_dynamic_gas')]:
    rec, = [r for r in census['records'] if r['start'] == peer]
    assert name in rec['source_symbol']
    pos = rec['source_offset']
    obj = objects[pos:pos + rec['source_body_len']]
    assert HASH(obj) == rec['source_body_sha256']
    body, ins = decode(peer)
    assert HASH(body) == rec['target_body_sha256']
    fields = []
    for r in rec['relocations']:
        off, kind = r['offset'], r['kind']
        assert r['width'] == 4 and r['addend'] == -4 and obj[off:off+4] == bytes(4)
        i, = [i for i in ins if i.address + i.disp_offset == peer + off and i.disp_size == 4]
        dest = rip(i)
        if kind == 2:
            assert i.mnemonic == 'lea' and dest in locations
            base, = [a for a in candidates if abs(dest - a) <= 3 * 24]
            peer_bases.add(base)
            assert base != anchor
            predicted = anchor + (dest - base)
            assert locations[predicted] == locations[dest]
            print(f'peer {dest:x} base={base:x} offset={dest-base} location={locations[dest][2:]} -> {predicted:x}')
        else:
            assert kind == 9 and i.mnemonic == 'call'
            helper = relative[dest]
            label = windows[helper]['label']
            assert ('sub_overflow' if locations[fields[-1][2]][2] == 546 else 'overflow_panic3add') in label
            predicted, = [a for a, v in relative.items() if v == helper]
            print(f'GOT {predicted:x} RELATIVE {helper:x}', windows[helper]['id'])
        fields.append((off, kind, predicted))
    plan.append((obj, fields))
peer_base, = peer_bases
unused, = set(candidates) - {anchor, peer_base}

# Derive the two function bases from the actual caller, before inspecting
# either destination. Compare immutable byte slices and signed ELF expressions.
_, caller = decode(0x2994990)
calls = [i for i in caller if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM]
for call in calls:
    show(call)
host1, host2, gas, refund = [i.operands[0].imm for i in calls]
assert host1 == host2 == 0x2977910


def compare(obj, fields, start, body):
    cursor = 0
    for off, kind, destination in fields:
        if obj[cursor:off] != body[cursor:off]:
            raise ValueError('non-relocation difference')
        # Both R_X86_64_PC32 and GOTPCREL use a -4 addend here.
        value = destination - 4 - (start + off)
        if struct.pack('<i', value) != body[off:off+4]:
            raise ValueError(f'wrong placement at {start+off:x}')
        cursor = off + 4
    if obj[cursor:] != body[cursor:]:
        raise ValueError('tail difference')


def check_record(raw, expected):
    if struct.unpack('<QQII', raw) != (0, *expected[1:]):
        raise ValueError('invalid Location payload')


for (obj, fields), start in zip(plan, (refund, gas), strict=True):
    body, ins = decode(start)
    row = windows[start]
    assert row['id'] == f'node115-xcopy-{start:x}' and HASH(body) == row['target_body_sha256']
    assert len(obj) == len(body)
    compare(obj, fields, start, body)
    print(row['id'], 'DW4 unlinked hex', obj.hex())
    raw = [n for n, (x, y) in enumerate(zip(obj, body)) if x != y]
    pc = [n for off, k, _ in fields if k == 2 for n in range(off, off+4)]
    assert raw == sorted(n for off, _, _ in fields for n in range(off, off+4))
    source = registered[start]['source']
    offset = source['offset']
    prior = copies[offset:offset + source['length']]
    assert len(prior) == len(body) and HASH(prior) == source['body_sha256']
    diffs = [n for n, (x, y) in enumerate(zip(prior, body)) if x != y]
    # Keep both historical lists after compaction of the generated catalogue.
    historical = {
        0x299f680: [476, 477, 478, 479, 613, 614, 615, 616, 643, 644, 645, 646],
        0x299f910: [326, 327, 328, 329],
    }[start]
    assert diffs == pc == historical
    assert row['bytes'] == len(body) and row['raw_equal_bytes'] == len(body) - len(diffs)
    if 'raw_difference_offsets' in row:
        assert row['raw_difference_offsets'] == historical
    print('unlinked differences', raw, 'registered differences', pc, 'placed differences 0')
    for off, kind, dest in fields:
        print(f'+{off} type={kind} A=-4 S/G={dest:x} P={start+off:x} value={dest-4-start-off}')
        j, = [j for j, i in enumerate(ins) if i.address + i.disp_offset == start + off and i.disp_size == 4]
        i = ins[j]
        if kind == 2:
            arith, edge = ins[j-2:j]
            line = locations[dest][2]

            if line == 503:
                # The unsigned carry branch jumps over a normal return.
                edge, = [b for b in ins if b.mnemonic == 'jb' and b.operands[0].imm == i.address]
                arith = ins[ins.index(edge)-1]
                assert arith.mnemonic == 'add'
            else:
                assert arith.mnemonic == ('neg' if line == 546 else 'add')
                assert edge.mnemonic == 'jno' and edge.address + edge.size == i.address
            show(arith)
            show(edge)
            pos = dest - data['sh_addr']
            record = buf[pos:pos+24]
            check_record(record, locations[dest])
            print(f'data {dest:x} RELATIVE {relative[dest]:x}', record.hex())
        show(i)
    # Select a real duplicate record with identical path, line and column.
    off, kind, dest = fields[0]
    other = unused + dest - anchor
    assert locations[other] == locations[dest]
    try:
        compare(obj, [(off, kind, other), *fields[1:]], start, body)
    except ValueError as exc:
        print('reject duplicate', hex(other), exc)
    else:
        raise AssertionError('false placement accepted')
    pos = dest - data['sh_addr']
    damaged = bytearray(buf[pos:pos+24])
    damaged[20] ^= 1
    try:
        check_record(damaged, locations[dest])
    except ValueError as exc:
        print('reject corrupt column', hex(dest), exc)
    else:
        raise AssertionError('corrupt record accepted')
