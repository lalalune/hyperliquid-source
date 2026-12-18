"""RE-004 #3913. Compare register_referrer and follow the post-LTO call symbols."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-set-referrer')]
import fees_credit_distribution_115 as target
from fde_extents import eh_frame_records
from verify import parse, digest, BINDINGS

WINDOW_PREFIX = 'node115-fees-register-referrer-3c193d0'
START, END = 0x3c193d0, 0x3c1a24b


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert (r['start'], r['end']) == (START, END)
    path = HERE.relative_to(ROOT).as_posix()
    evidence, data = path + '/census.json', path + '/bodies.bin'
    row = dict(id=WINDOW_PREFIX, target='node115', component='fees',
               start=START, end=END, comparison_mode='extent-mismatch',
               label='FeeTracker register or modify a referral code',
               target_body_sha256=r['target_body_sha256'], evidence=evidence,
               source_kind='Rust 1.95.0 ThinLTO indexed referral ledger',
               boundary_basis='Full .eh_frame FDE versus full STT_FUNC',
               source=dict(path=data, encoding='binary', offset=0, length=r['source_bytes'],
                           body_sha256=r['source_body_sha256']))
    return dict(windows=[row], evidence_sha256={data: bodies_sha, evidence: census_sha})


# Main object RELA ordinal -> callee VA and its ordered #115 references.
# Pinned observations, not a prediction of the link layout.
EDGES = {
    0: (0x3ccb770, '5entry', '3dacee0 393c690 4556550 387feb0 458fc90 64df4a0 393c690 64dfb50 64df4a0 63f0a50 63f0a50'),
    8: (0x3cc9c90, '5entry', '3dd33c0 3904b80 64df4a0 3904b80 4556ea0 38825b0 64df4a0 64df4a0 64df4a0 3904b80 64df4a0 3904b80 64dfb50 64df4a0 64df4a0 64df4a0 63f0a50'),
    12: (0x455c290, 'binary_search_by', '64dfb50 ' * 5),
    13: (0x370b790, 'insert_entry', '351a320 64df480 64df490 4585c0 6465080 64df730 34ac670 64df4c0 36dc620 63f0a50 64df4c0'),
    14: (0x4548960, 'insert_mut', '64eaca0 457adf0 457adf0 7d3dad 648f368 64df6b8 4535f30 63f0a50 64df4c0'),
    15: (0x45479a0, 'insert_mut', '64eac30 4579e10 4579e10 7d3dad 648f368 64df6b8 64df4a0 63f0a50'),
    16: (0x3709200, 'insert_entry', '34fb550 64df480 64df490 4585c0 6465080 64df730 64df4a0 63f0a50'),
    17: (0x39023e0, '6remove', '64dfb50 3712e80 64df4a0'),
    18: (0x4556ea0, 'binary_search_by', '64dfb50 ' * 5),
    19: (0x3dd33c0, 'from_iter', '64df498 64df480 3904b80 3904b80 64df4a0 3904b80 43bd910 393ca80 64df4c0 393ca80 64df4c0 3d95a10 63f0a50 393ca80 63f0a50 64df4c0'),
    31: (0x4579e10, 'wrap_copy', '64df568 ' * 9),
    43: (0x3d16920, 'drop_in_place', '64df4a0'),
}


def functions(build):
    directory = ROOT / f'work/referrer-build/out-{build}/release/deps'
    result = {}
    for path in directory.glob('*.rcgu.o.rcgu.o'):
        secs, content, by, symbols = parse(path.read_bytes())
        for name, typ, idx, value, size in symbols:
            if typ != 2 or not idx or not name or secs[idx]['name'] != '.text.' + name:
                continue
            body = content[idx]
            if value or size != len(body):
                continue
            fields = []
            for off, info, addend in struct.iter_unpack('<QQq', by.get('.rela.text.' + name, b'')):
                sym = symbols[info >> 32][0].removeprefix('.text.')
                fields.append(dict(offset=off, kind=info & 0xffffffff, addend=addend, symbol=sym))
            result.setdefault(name, []).append((body, fields, by.get('.gcc_except_table.' + name, b'')))
    return result


def select(funcs, fragment):
    name, = [s for s in funcs if fragment in s]
    return name


def extract(funcs, name):
    (body, fields, table), = funcs[name]
    for r in fields:
        off = r['offset']
        assert r['kind'] in (2, 4, 9) and r['addend'] == -4 and body[off:off+4] == bytes(4)
    return body, fields, table


def inspect(build, img, frames, calls):
    funcs = functions(build)
    name = select(funcs, '17register_referrer17h')
    raw, fields, table = extract(funcs, name)
    dst = img.read(START, END-START)
    assert len(raw) == 3697 and len(dst) == 3707 and frames[START]['end'] == END
    assert raw[:13] == dst[:13] and raw[13] != dst[13]
    record = dict(start=START, end=END, fde=frames[START], calls=calls,
                  target_hex=dst.hex(), target_body_sha256=digest(dst),
                  source_body_sha256=digest(raw), source_bytes=len(raw), symbol=name,
                  object_fields=fields, exception_hex=table.hex())
    report = []
    data = bytearray(raw)
    for ordinal, (va, role, refs) in EDGES.items():
        r = fields[ordinal]
        assert r['kind'] == 4 and role in r['symbol'] and raw[r['offset']-1] == 0xe8
        assert va in calls.values()
        report.append((va, r['symbol'], [int(s, 16) for s in refs.split()]))
    for i, j in [(0,5), (8,25), (15,26), (16,27)]:
        assert fields[i]['symbol'] == fields[j]['symbol']
    report.append((0x3c17590, select(funcs, '12set_referrer12set_referrer17h'), [r[2] for r in BINDINGS]))
    helpers = []
    for va, symbol, refs in report:
        body, rels, table = extract(funcs, symbol)
        frame = frames[va]
        assert va + len(body) == frame['end']
        target_bytes = img.read(va, len(body))
        placed = bytearray(body)
        for field, dest in zip(rels, refs, strict=True):
            off = field['offset']
            struct.pack_into('<i', placed, off, dest - va - off - 4)
            field['destination'] = dest
        assert placed == target_bytes, hex(va)
        for off in range(len(body)):
            placed[off] ^= 1
            assert placed != target_bytes
            placed[off] ^= 1
        assert bool(table) == bool(frame['lsda'])
        if table:
            assert img.read(frame["lsda"], len(table)) == table, hex(va)
        helpers.append(dict(frame=frame, symbol=symbol, length=len(body), offset=len(data),
                            raw_equal=sum(x == y for x,y in zip(body, target_bytes)),
                            object_sha256=digest(body), target_sha256=digest(target_bytes),
                            exception_hex=table.hex(), fields=rels))
        data.extend(body)
    return record, helpers, bytes(data)


def main():
    data = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(data))
    img = target.Image(data)
    frames = {r['start']: r for r in eh_frame_records(data)[1]}
    fdes = target.Fdes(img)
    callers = target.slot_callers(img, fdes, 0x64e6a38)
    assert callers == [0x285c730, 0x28cd7a0, 0x2c0d190, 0x5342cd0, 0x5342d80, 0x538cd30, 0x5397b50, 0x54fa870, 0x54ffb10]
    a, _, size, _ = img.sec['.rela.dyn']
    slots = {s: (kind, value) for s, kind, value in struct.iter_unpack('<QQq', img.read(a, size))}
    assert slots[0x64e6a38] == (8, START)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    sites = {}
    for caller in callers:
        extent = frames[caller]['end'] - caller
        for ins in decoder.disasm(img.read(caller, extent), caller):
            if ins.bytes[:2] == b'\xff\x15' and ins.address + 6 + ins.disp == 0x64e6a38:
                sites[hex(ins.address)] = caller
    assert sorted(set(sites.values())) == callers
    calls = {}
    for ins in decoder.disasm(img.read(START, END-START), START):
        if ins.mnemonic == 'call':
            op, = ins.operands
            if op.type == capstone.x86.X86_OP_IMM:
                dest = op.imm
            elif op.type == capstone.x86.X86_OP_MEM:
                assert op.mem.base == capstone.x86.X86_REG_RIP
                dest = ins.address + ins.size + op.mem.disp
            else:
                assert ins.address == 0x3c19e84 and ins.op_str == 'r13'
                dest = 'r13'
            calls[hex(ins.address)] = dest
    assert ins.address + ins.size == END
    record, helpers, bodies = inspect('a', img, frames, calls)
    assert (record, helpers, bodies) == inspect('b', img, frames, calls)
    print('Two builds agree. Slot 0x64e6a38 callers', [hex(x) for x in callers])
    print('0x3c193d0: 3697 compiled vs 3707 target, unequal extent, no masks')
    for h in helpers:
        print(hex(h['frame']['start']), h['raw_equal'], '/', h['length'], 'raw,',
              len(h['fields']), 'bound fields, LSDA bytes', len(bytes.fromhex(h['exception_hex'])))
    bindings = {}
    for f in {r['destination'] for h in helpers for r in h['fields'] if r['kind'] == 9}:
        kind, value = slots[f]
        if kind == 8:
            bindings[hex(f)] = hex(value)
        else:
            assert kind & 0xffffffff == 6 and value == 0
            sym = img.sec['.dynsym'][0] + (kind >> 32) * 24
            off, = struct.unpack('<I', img.read(sym, 4))
            name = img.read(img.sec['.dynstr'][0] + off, 16).split(b'\0')[0].decode()
            assert name in ('memmove', 'memcmp')
            bindings[hex(f)] = name
    print('Caller sites', list(sites))
    report = dict(target_sha256=target.SHA256, caller_sites=sites, records=[record],
                  helper_slots=dict(sorted(bindings.items())), comparisons=helpers)
    for name, blob in [('bodies.bin', bodies), ('census.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(blob)
        assert (HERE / name).read_bytes() == blob, name


if __name__ == '__main__':
    main()
