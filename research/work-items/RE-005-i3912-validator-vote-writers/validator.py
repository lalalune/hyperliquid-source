"""Static #115 verifier for the tagged ValidatorL1VoteAction serializers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from unwind_compare_115 import Image, Object, TARGET_NAMES, FIELDS

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"
# Complete FDE size, caller, wire format, tuple writer, O writer.
WRITERS = {
    0x50CD9B0: (5208, 0x4D84400, 'rmp-borrowed', 0x51176C0, 0x5128050),
    0x50D0CC0: (5085, 0x4D86D80, 'rmp-owned', 0x5117420, 0x5128BB0),
    0x46D0470: (5078, 0x36B1600, 'rmp-borrowed', 0x471C8E0, 0x47226F0),
    0x46CDE00: (5088, 0x36B3F80, 'rmp-owned', 0x471CD40, 0x4729020),
    0x50CEE10: (5483, 0x4D81E00, 'json-pretty', 0x5117A00, 0x5120790),
    0x50D20A0: (5115, 0x4D89700, 'json-compact', 0x5117C60, 0x512C3C0),
    0x46D1DD0: (5480, 0x36AEF70, 'json-pretty', 0x471CB10, 0x47206E0),
}
LITERALS = {
    'rmp': "D G PerpCoin C TokenName P UnvalidatedCollection Q Address O E Unvalidated "
           "Unvalidated Address UnvalidatedString User token Address User technicalStaker "
           "treasuryStaker Address User treasuryEvmAddress evmRebalanceContract",
    'json': "D G PerpCoin C TokenName Unvalidated Address P UnvalidatedCollection Q Address "
            "O E token Address Unvalidated UnvalidatedString User User technicalStaker "
            "treasuryStaker treasuryEvmAddress evmRebalanceContract User",
    'local-json': "D G PerpCoin C TokenName P UnvalidatedCollection Q Address O E token Address "
                  "Unvalidated Unvalidated Address UnvalidatedString User User User technicalStaker "
                  "treasuryStaker treasuryEvmAddress evmRebalanceContract",
}
PANIC = "internal error: entered unreachable code"
LOCATIONS = {
    "json-compact": [PANIC, (641, 42)],
    "json-pretty": [PANIC, (664, 42), PANIC, (664, 42), (2022, 9), (2032, 9)],
}
ARCH = Cs(CS_ARCH_X86, CS_MODE_64)
ARCH.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def body(im, va):
    return im.body(va, im.fdes[va]['end'] - va)


def field(raw, start, at):
    return start + at + 4 + struct.unpack_from("<i", raw, at)[0]


def ro(im, va, n, section='.rodata'):
    off = im._offset(section, va)
    assert im._offset(section, va+n-1) == off+n-1
    return im.data[off:off+n]


def relative(im):
    sec = im.secs['.rela.dyn']
    tab = im.data[sec['offset']:sec['offset'] + sec['size']]
    return {offset: addend for offset, info, addend in struct.iter_unpack('<QQq', tab) if info == 8}


def ins_glob_dat(im, dest):
    sec = im.secs['.rela.dyn']
    table = im.data[sec['offset']:sec['offset'] + sec['size']]
    sym, = [info >> 32 for off, info, add in struct.iter_unpack('<QQq', table)
            if off == dest and info & 0xffffffff == 6 and add == 0]
    return list(im._symtab('.dynsym', '.dynstr'))[sym][0]


def assembly(raw, start):
    code = list(ARCH.disasm(raw, start))
    assert sum(i.size for i in code) == len(raw)
    return code


def dispatch(im, va):
    _, parent, fmt, *_ = WRITERS[va]
    rmp = fmt.startswith('rmp')
    site = parent + (0x1a1a if rmp else 0x17ee)
    arm = site - (101 if rmp else 95)
    p = body(im, parent)
    raw = p[arm-parent:site-parent+5]
    starts = {i.address for i in assembly(p, parent)}
    assert arm in starts and site in starts
    assert raw[:4].hex() == ('4883c608' if rmp else '4883c708')
    assert raw[-5] == 0xe8 and field(raw, arm, len(raw)-4) == va
    addr = 4
    words = {}
    for i, name in enumerate(('Action', 'ValidatorL1Vote', 'type', 'validatorL1Vote')):
        assert raw[addr:addr+3] == b'\x48\x8d\x05'
        dest = field(raw, arm, addr+3)
        addr += 7
        offset = 16*i + 8*rmp
        store = b'\x48\x89\x44\x24' + bytes([offset]) if offset else b'\x48\x89\x04\x24'
        assert raw[addr:addr+len(store)] == store
        addr += len(store)
        assert raw[addr:addr+9] == b'\x48\xc7\x44\x24' + bytes([offset+8]) + struct.pack('<I', len(name))
        addr += 9
        assert ro(im, dest, len(name)) == name.encode()
        words[name] = hex(dest)
    assert raw[addr:-5].hex() == ('4889542448488d5424084889df' if rmp else '48897424404889e6')
    return dict(parent=hex(parent), arm=hex(arm), site=hex(site), code=raw.hex(), words=words)


def refs(raw, start):
    code = assembly(raw, start)
    edges, branches = {}, []
    boundary = {i.address for i in code}
    for ins in code:
        k = ins.address - start + ins.size - 4
        if ins.mnemonic == 'call' and ins.operands[0].type == X86_OP_IMM:
            assert ins.bytes[0] == 0xe8 and ins.size == 5
            edges[k] = (4, ins.operands[0].imm)
        elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands):
            assert ins.mnemonic in ('call', 'lea', 'jmp', 'mov')
            assert ins.disp_offset == ins.size - 4 and ins.disp_size == 4
            edges[k] = (2 if ins.mnemonic == 'lea' else 9, ins.address+ins.size+ins.disp)
        elif ins.group(CS_GRP_JUMP):
            if ins.operands[0].type == X86_OP_IMM:
                dest = ins.operands[0].imm
                if dest not in boundary:
                    assert ins.mnemonic == 'jmp' and ins.size == 5
                    edges[k] = (4, dest)
                else:
                    branches.append([ins.address-start, dest-start])
            else:
                assert ins.mnemonic == 'jmp' and ins.op_str == 'rax'
    assert all(field(raw, start, k) == dest for k, (_, dest) in edges.items())
    return edges, branches, boundary


def read_data(im, slot, dest, expect, start, boundary):
    if expect is None:
        table = [dest + d for d in struct.unpack('<7i', ro(im, dest, 28))]
        assert len(set(table)) == 7 and all(va in boundary for va in table)
        return dict(table=dict(zip('DQCPGOE', [v-start for v in table])))
    if isinstance(expect, str):
        assert ro(im, dest, len(expect)) == expect.encode(), (hex(dest), expect)
        return dict(literal=expect)
    _, length, line, col = struct.unpack('<QQII', ro(im, dest, 24, '.data.rel.ro'))
    path = ro(im, slot[dest], length).decode()
    assert path.endswith('/src/ser.rs') and 'serde_json' in path
    assert (line, col) == expect
    return dict(path=path[path.rindex('serde_json'):], file_va=hex(slot[dest]), line=line, column=col)


def target_info(im, slot, va):
    n, _, fmt, tuple_writer, outcome_writer = WRITERS[va]
    raw = body(im, va)
    assert len(raw) == n
    edges, branches, boundary = refs(raw, va)
    kind = 'local-json' if va == 0x46d1dd0 else fmt.split('-')[0]
    values = [None, *LITERALS[kind].split(), *LOCATIONS.get(fmt, [])]
    assert len(values) == sum(k == 2 for k, _ in edges.values())
    assert sum(dest == tuple_writer for _, dest in edges.values()) == 4
    assert sum(dest == outcome_writer for _, dest in edges.values()) == 1
    data, calls, targets = [], [], {}
    for offset, (k, dest) in edges.items():
        row = dict(offset=offset, dest=hex(dest))
        if k == 2:
            row.update(read_data(im, slot, dest, values.pop(0), va, boundary))
            data.append(row)
        else:
            if k == 9 and dest == 0x64df508:
                assert ins_glob_dat(im, dest) == 'memcpy'
                row['import'] = 'memcpy'
                calls.append(row)
                continue
            if k == 9:
                dest = slot[dest]
                row['relative'] = hex(dest)
            calls.append(row)
            if dest == 0x63f0a50:
                assert plt(im, dest) == '_Unwind_Resume'
                row['import'] = '_Unwind_Resume'
                continue
            code = body(im, dest)
            targets[hex(dest)] = dict(size=len(code), sha256=digest(code))
    return dict(va=hex(va), end=hex(va+n), target_body_sha256=digest(raw), fmt=fmt, frame=im.fdes[va],
                caller=dispatch(im, va), data=data, calls=calls, targets=targets, branches=branches)

# All seven observed callers are checked. Only the last owned MessagePack
# profile wasn't already registered in RE-005-node115-vote-msgpack-serializers.
START = 0x50D0CC0
PROFILE = Path("research/work-items/RE-005-node115-vote-msgpack-serializers")
RECORDS_SHA = '9e1c3283145908b41ecbdd39151476c5d730f7927ae64969c510154c2d68a5f0'


def plt(im, pc):
    op = ro(im, pc, 6, '.plt')
    assert op[:2] == b'\xff\x25'
    addr = field(op, pc, 2)
    dyn = im.secs['.rela.plt']
    data = ro(im, dyn['address'], dyn['size'], '.rela.plt')
    index, = [v >> 32 for a, v, n in struct.iter_unpack('<QQq', data)
              if a == addr and v & 0xffffffff == 7 and not n]
    return list(im._symtab('.dynsym', '.dynstr'))[index][0]


def unwind(frame):
    return json.loads(json.dumps({k: frame[k] for k in (*FIELDS, 'sites', 'filters')},
                                 default=bytes.hex, sort_keys=True))


def relocations(obj, i, off, n):
    return [dict(offset=k-off, kind=tag, width=4, addend=add, symbol=obj.symbol(sym))
            for k, (tag, sym, add) in sorted(obj.relocations(i).items()) if off <= k < off+n]


def object_index(folder):
    names = {}
    for file in sorted(folder.glob("deps/vote_msgpack-*.rcgu.o")):
        obj = Object(file.read_bytes())
        for fn, i, off, n in obj.functions():
            for name in fn:
                names.setdefault(name, []).append((obj, i, off, n))
    return names


def extract_helper(node, dest, im, pc, names, symbol):
    if symbol == '_Unwind_Resume':
        assert plt(node, dest) == plt(im, pc) == symbol
        return dict(status='plt')
    assert im.names[pc] == symbol
    compiled, target = body(im, pc), body(node, dest)
    report = dict(source_size=len(compiled), target_size=len(target))
    if symbol.startswith('_rjem_'):
        assert symbol in ('_rjem_malloc', '_rjem_sdallocx')
        return dict(report, status='native-extent')
    # Some drop glue has duplicate local symbols. Keep only definitions
    # consistent with the resolved linker destination and its metadata.
    possible = []
    for obj, i, off, n in names[symbol]:
        if n != len(compiled):
            continue
        raw = obj.section(i)[off:off+n]
        rows = relocations(obj, i, off, n)
        if not compare(raw, compiled, rows)['relocation_qualified']:
            continue
        if unwind(obj.frame(i, off)) != unwind(im.frame(pc)):
            continue
        possible.append((raw, rows))
    assert possible, symbol
    raw, rows = possible[0]
    assert all(raw == x and rows == y for x, y in possible)
    report.update(body=raw.hex(), relocations=rows, frame=unwind(im.frame(pc)))
    return dict(report, **helper_metrics(node, dest, report))


def helper_metrics(node, dest, record):
    raw, target = bytes.fromhex(record['body']), body(node, dest)
    assert len(raw) == record['source_size'] and len(target) == record['target_size']
    metadata = unwind(node.frame(dest))
    gaps = [k for k, v in metadata.items() if v != record['frame'][k]]
    if len(raw) != len(target):
        return dict(status='rust-extent', frame_gaps=gaps)
    metrics = compare(raw, target, record['relocations'])
    assert not gaps and metrics['relocation_qualified']
    return dict(status='fixed-and-frame', frame_gaps=gaps, comparison=metrics)


def object_data(obj, fn_index, at, expected):
    kind, si, add = obj.relocations(fn_index)[at]
    assert (kind, add) == (2, -4)
    _, _, idx, offset, _ = obj.syms[si]
    if 'table' in expected:
        table = obj.relocations(idx)
        for j, address in enumerate(expected['table'].values()):
            typ, sym, val = table[offset+4*j]
            _, _, sec, start, _ = obj.syms[sym]
            assert typ == 2 and sec == fn_index and start + val - 4*j == address
    elif idx:
        word = expected['literal'].encode()
        assert obj.section(idx)[offset:offset+len(word)] == word
    # External definitions are checked after real linking below.


def data_at(im, va, edges, boundary, expected):
    for row in expected:
        kind, dest = edges[row['offset']]
        assert kind == 2
        found = read_data(im, {}, dest, row.get('literal'), va, boundary)
        assert found == {k: v for k, v in row.items() if k not in ('offset', 'dest')}


def check_roles(helpers):
    symbols = [v['symbol'] for v in helpers.values()]
    output = subprocess.check_output(['c++filt', '-s', 'rust', '-p', *symbols], text=True)
    for line, item in zip(output.splitlines(), helpers.values(), strict=True):
        # Short names use the same convention as the preceding evidence.
        name = re.sub(r'\[[0-9a-f]+\]', '', line)
        assert re.sub(r'\b(?!at_)\w+::(?=\w)', '', name) == item['role']


def extract(node, report, build):
    folder = build / 'third/release'
    image = Image((folder / 'vote_msgpack').read_bytes())
    names, slots = object_index(folder), relative(image)
    n = WRITERS[START][0]
    va, = [k for k, v in image.names.items() if 'ValidatorL1VoteAction' in v and
           'TaggedSerializer' in v and k in image.fdes and len(body(image, k)) == n]
    name = image.names[va]
    (obj, sec, off, size), = names[name]
    assert off == 0 and n == size
    raw = obj.section(sec)
    linked = body(image, va)
    rows = relocations(obj, sec, off, n)
    info = unwind(obj.frame(sec, off))
    assert info == unwind(image.frame(va)) == unwind(node.frame(START))
    prev = (build / 'input' / PROFILE / 'records.json').read_bytes()
    assert digest(prev) == RECORDS_SHA
    model = json.loads(prev)['models'][9]
    assert model['body'] == raw.hex()
    fields = {r['offset']: r for r in model['fields']}
    assert len(rows) == len(fields)
    edges, branches, boundary = refs(linked, va)
    assert branches == report['branches']
    assert compare(raw, linked, rows)['relocation_qualified']
    assert [(r['offset'], r['kind']) for r in rows] == [(k, v[0]) for k, v in edges.items()]
    assert all(fields[r['offset']]['kind'] == r['kind'] and
               fields[r['offset']]['addend'] == r['addend'] == -4 for r in rows)
    for item in report['data']:
        object_data(obj, sec, item['offset'], item)
    data_at(image, va, edges, boundary, report['data'])
    compiled = {r['offset']:r for r in rows}
    helpers = {}
    for item in report['calls']:
        k = item['offset']
        dest = item.get('relative', item['dest'])
        kind, pc = edges[k]
        if kind == 9:
            pc = slots[pc]
        symbol = compiled[k]['symbol']
        role = fields[k]['role']
        if dest not in helpers:
            detail = extract_helper(node, int(dest, 16), image, pc, names, symbol)
            helpers[dest] = dict(symbol=symbol, role=role, sites=[], linked_va=hex(pc), **detail)
        r = helpers[dest]
        assert (r['symbol'], r['role'], r['linked_va']) == (symbol, role, hex(pc))
        r['sites'].append(k)
    check_roles(helpers)
    record = dict(start=START, end=START+len(raw), source_offset=0, symbol=name,
                  source_body_sha256=digest(raw), relocations=rows,
                  linked_va=hex(va), linked_body=linked.hex(), frame=info, helpers=helpers,
                  comparison=compare(raw, body(node, START), rows))
    return record, raw

def operands(raw, va, report):
    assert all(field(raw, va, r['offset']) == int(r['dest'], 16)
               for r in report['data'] + report['calls'])


def bindings(raw, va, report, rows):
    operands(raw, va, report)
    edges, branches, _ = refs(raw, va)
    assert branches == report['branches']
    assert [(r['offset'], r['kind']) for r in rows] == [(k, v[0]) for k, v in edges.items()]
    assert all(r['width'] == 4 and r['addend'] == -4 for r in rows)
    assert {v['offset']: int(v['dest'], 16) for v in report['data'] + report['calls']} == {
        k:dest for k, (_, dest) in edges.items()}


def verify(node, reports, record, raw):
    target, report = body(node, START), reports[hex(START)]
    assert record['start'] == START and record['source_body_sha256'] == digest(raw)
    assert record['end'] == START + len(raw) and record['source_offset'] == 0
    rows = record['relocations']
    bindings(target, START, report, rows)
    metrics = compare(raw, target, rows)
    assert metrics == record['comparison'] and metrics['relocation_qualified']
    assert metrics['non_relocation_bytes'] == 4617 and len(rows) == 117
    assert unwind(node.frame(START)) == record['frame']
    linked = bytes.fromhex(record['linked_body'])
    assert compare(raw, linked, rows)['relocation_qualified']
    helpers = record['helpers']
    assert len(helpers) == 24
    symbols = {r['offset']:r['symbol'] for r in rows}
    for dest, r in helpers.items():
        expected = [item['offset'] for item in report['calls'] if item.get('relative', item['dest']) == dest]
        assert expected == r['sites'] and all(symbols[k] == r['symbol'] for k in expected)
        if r['status'] == 'plt':
            assert plt(node, int(dest, 16)) == r['symbol'] == '_Unwind_Resume'
        elif r['status'] == 'native-extent':
            assert r['symbol'] in ('_rjem_sdallocx', '_rjem_malloc')
            assert r['source_size'] != r['target_size'] == report['targets'][dest]['size']
        else:
            for k, v in helper_metrics(node, int(dest, 16), r).items():
                assert r[k] == v
    assert sum(len(v['sites']) for v in helpers.values()) == len(report['calls']) == 91
    matches = [v for v in helpers.values() if v['status'] == 'fixed-and-frame']
    assert len(matches) == 17
    assert sum(v['status'] == 'rust-extent' for v in helpers.values()) == 4
    print(f"0x{START:x} complete {len(raw)} B. Raw {metrics['raw_equal_bytes']}, "
          f"fixed {metrics['equal_non_relocation_bytes']}/{metrics['non_relocation_bytes']}. "
          f"{len(rows)} four-byte ELF relocations. CIE/CFI/LSDA agree, {len(record['frame']['sites'])} call sites.")
    print("91 linked calls, 17 Rust helper bodies agree at fixed bytes and unwind metadata. "
          "Four Rust extents and two allocator extents differ. One PLT import.")


def expect_failure(action):
    try:
        action()
    except (AssertionError, ValueError):
        return
    raise AssertionError("corruption accepted")


def controls(node, reports, record, raw):
    report = reports[hex(START)]
    rows, original = record['relocations'], body(node, START)
    mask = {r['offset']+i for r in rows for i in range(4)}
    bad = bytearray(raw)
    for at in range(len(raw)):
        if at in mask:
            continue
        bad[at] ^= 1
        assert not compare(bad, original, rows)['relocation_qualified']
        bad[at] ^= 1
    expect_failure(lambda: compare(raw[:-1], original, rows))
    expect_failure(lambda: compare(raw, original, rows + [rows[0]]))
    assert not compare(raw, original, rows[1:])['relocation_qualified']
    for row in rows:
        at = row['offset']
        bad = bytearray(original)
        bad[at] ^= 1
        assert compare(raw, bad, rows)['relocation_qualified']
        expect_failure(lambda: operands(bad, START, report))
    item = report['data'][0]
    assert 'table' in item
    wrong = dict(item['table'])
    wrong['D'], wrong['Q'] = wrong['Q'], wrong['D']
    edges, _, boundary = refs(original, START)
    expect_failure(lambda: data_at(node, START, edges, boundary, [dict(item, table=wrong)]))
    expect_failure(lambda: data_at(node, START, edges, boundary, [dict(report['data'][1], literal='Q')]))
    expect_failure(lambda: verify(node, reports, dict(record, frame=dict(record['frame'], lsda='')), raw))
    print("Rejected all 4617 one-bit fixed-byte corruptions, truncation, duplicate or missing relocation, "
          "117 retargeted operands, swapped D/Q table entries, changed D key and missing LSDA.")


def candidate():
    p = HERE.relative_to(ROOT).as_posix()
    evidence, source = p+'/records.json', p+'/bodies.bin'
    va = START
    packet = json.loads((ROOT/evidence).read_bytes())
    r = packet['records'][0]
    t = packet['targets'][hex(va)]
    record = dict(id=f"node115-aw-validator-vote-{va:x}",
                  label="Tagged ValidatorL1VoteAction::serialize, owned MessagePack",
                  target="node115", component="action-wire", start=va, end=va+WRITERS[va][0],
                  target_body_sha256=t['target_body_sha256'], evidence=evidence,
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=r['source_body_sha256']),
                  source_kind="first-party clean-room Rust, rustc 1.95.0 ThinLTO",
                  boundary_basis="Complete #115 FDE and equal compiler symbol extent. CIE, CFI, LSDA "
                                 "and jump table agree. Linked helper gaps in records.json.",
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[record], evidence_sha256={x:digest((ROOT/x).read_bytes()) for x in (evidence, source)})


def portable(value):
    # Link addresses and Rust disambiguators can change with build paths.
    if isinstance(value, dict):
        return {k:portable(v) for k, v in value.items() if k not in ('symbol', 'linked_va', 'linked_body')}
    if isinstance(value, list):
        return [portable(v) for v in value]
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action='store_true')
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    data = TARGET.read_bytes()
    assert digest(data) == SHA
    print("Static Linux x86-64 node #115", SHA)
    node = Image(data, TARGET_NAMES)
    slot = relative(node)
    targets = {hex(k):target_info(node, slot, k) for k in WRITERS}
    print("Seven dispatch sites and all seven writer FDEs,", sum(len(v['data']) for v in targets.values()),
          "data operands including 49 jump-table destinations,",
          sum(len(v['calls']) for v in targets.values()), "call operands.")
    evidence, source = HERE/'records.json', HERE/'bodies.bin'
    if args.build:
        new, blob = extract(node, targets[hex(START)], args.build)
        verify(node, targets, new, blob)
        print("Bound all compiler relocations to the linked build and the upstream model.")
    if args.write:
        assert args.build
        source.write_bytes(blob)
        packet = dict(target_sha256=SHA, profile_sha256=RECORDS_SHA, targets=targets, records=[new])
        evidence.write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n")
    packet, raw = json.loads(evidence.read_bytes()), source.read_bytes()
    assert packet['target_sha256'] == SHA and packet['profile_sha256'] == RECORDS_SHA
    assert packet['targets'] == targets
    record, = packet['records']
    if args.build:
        assert blob == raw and portable(new) == portable(record)
    verify(node, targets, record, raw)
    controls(node, targets, record, raw)
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(), indent=2, sort_keys=True) + "\n")


if __name__ == '__main__':
    main()
