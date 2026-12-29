"""RE-012. Verify node #115 lock profiles and the shared minute counter offline."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-channels'))
from check import reject
from verify import (CONSTANTS, LOCATIONS, SHA256, Object, bind, compare, displacement,
                    load_image, require, select, sha, signed, stable)

ACCESS, SLICE, STRING, COUNT = 0x4770c30, 0x47735c0, 0x476f480, 0x4770c90
RESET, ACQUIRE, COMPUTE = 0x4780430, 0x47721f0, 0x4772530
CONSTANTS.update({0x7e1442: 5, 0x459f8c: 4, 0x43b857: 2, 0x7e1450: 26, 0x453530: 16})
LOCATIONS.add(0x64c66b8)
OPERANDS = {
    ACCESS: [0x7e1442, 0x459f8c, SLICE, 0x43b857, 0x64df6f0],
    SLICE: [0x64df720],
    STRING: [0x64df720],
    COUNT: [-0x1130, 0x5cdf410, 0x64e0510, 0x64dfdc8, 0x64dfdb8, 0x64e0990,
            0x7e1450, 0x453530, RESET, 0x64e0f38, 0x64c66b8, 0x64e1090,
            0x64e01f8, 0x63f0a50, 0x64e0f38, 0x64df4c0],
}


def observe(im):
    rel = im.relative()
    out = dict(target_sha256=SHA256, spans=[], calls=[], checks=[], records=[])
    mutations = 0

    def fixed(pc, expected):
        nonlocal mutations
        if isinstance(expected, str):
            expected = bytes.fromhex(expected)
        data = im.read(pc, len(expected))

        def check(raw):
            require(raw == expected, f'field at {pc:#x}')

        check(data)
        for i in range(len(data)):
            reject(check, data, i)
        mutations += len(data)
        out['checks'].append(dict(pc=pc, raw=data.hex()))

    def call(pc, target, slot=None):
        nonlocal mutations
        op = b'\xe8' if slot is None else b'\xff\x15'
        data = im.read(pc, len(op)+4)

        def check(raw):
            addr = displacement(pc, raw, len(op))
            require(raw.startswith(op) and (addr == target if slot is None else
                    addr == slot and rel.get(slot) == target), f'call at {pc:#x}')

        check(data)
        reject(check, data, 0)
        reject(check, data, len(op))
        mutations += 2
        out['calls'].append(dict(pc=pc, fde=im.fde(pc), raw=data.hex(),
                                 slot=slot, target=im.exact_fde(target)))

    def span(pc, end):
        require(im.fde(pc) == im.fde(end-1), 'cross-FDE span')
        out['spans'].append(dict(start=pc, end=end, fde=im.fde(pc), raw=im.read(pc, end-pc).hex()))

    def rip(pc, prefix, operand):
        op = bytes.fromhex(prefix)
        fixed(pc, op + struct.pack('<i', operand-pc-len(op)-4))

    def scalar(pc, operand, number):
        rip(pc, 'f20f1005', operand)
        fixed(operand, struct.pack('<d', number))

    for pc, op, slot, line, column in [
        (0x56498c8, '488d15', 0x64ab898, 110, 14),
        (0x4e450e4, '4c8d05', 0x649ee38, 125, 37),
        (0x4e451bf, '4c8d05', 0x649ee38, 125, 37),
        (0x4e47a6b, '4c8d05', 0x649ee50, 130, 37),
        (0x4e47b8a, '4c8d05', 0x649ee50, 130, 37),
    ]:
        rip(pc, op, slot)
        require(im.location(slot, rel) == ('net_utils/src/rw_lock.rs', line, column), 'source')
        fixed(slot+8, struct.pack('<QII', 24, line, column))

    span(0x56496ec, 0x564979b)
    span(0x56498c8, 0x5649c61)
    for pc in (0x56496ec, 0x564977a):
        rip(pc, '488d35', 0x92a82b)
    fixed(0x92a82b, b'compute_write/spawn_slow_abci_driver_apply_block')
    scalar(0x56496fb, 0x459038, .05)
    scalar(0x5649789, 0x458f50, .35)
    call(0x5649708, 0x51d4530)
    call(0x5649796, 0x51d4df0)
    call(0x56498df, 0x154c700, 0x64e1078)
    fixed(0x5649b01, 'b901000000')
    fixed(0x5649b5e, '31c9')
    call(0x5649b06, ACQUIRE, 0x64e5c00)
    call(0x5649b60, ACQUIRE, 0x64e5c00)
    fixed(0x5649bfa, '41c7862801000000ca9a3b')
    fixed(0x567c165, '41c7852801000000ca9a3b')
    for off, value in enumerate([0, 60_000, 525_600, 0]):
        fixed(0x5649c35 + 11*off, b'\x49\xc7\x86'+struct.pack('<II', 0xb20+8*off, value))

    rip(0x4772225, '488d05', SLICE)
    rip(0x4772564, '488d05', STRING)
    for pc in (0x4772241, 0x4772553):
        rip(pc, '488b05', 0x64eb1a0)
    require(rel[0x64eb1a0] == ACCESS, 'access formatter')
    for pc, addr, pattern in [
        (0x4772250, 0x434d59, b'\x11profiled_rw_lock/\xc0\x09/acquire_\xc0\x04_all\0'),
        (0x4772570, 0x434d7d, b'\x08compute_\xc0\x01/\xc0\0'),
        (0x47728d4, 0x432e2d, b'\x11profiled_rw_lock/\xc0\x01/\xc0\0'),
    ]:
        rip(pc, '488d35', addr)
        fixed(addr, pattern)
    scalar(0x477228d, 0x459818, .025)
    call(0x477229a, 0x1548bb0, 0x64e1020)
    fixed(0x47722a0, 'c68424fc02000001')
    fixed(0x47722d6, '0fb644240784c0741e48c78424080300000100000048b9000000000000d03f48898c2410030000')
    rip(0x4772478, '488d05', 0x64965c8)
    fixed(0x64965d0, struct.pack('<QQ', 96, 8))
    table = [rel[0x64965c8+i] for i in (0, 24, 32, 40)]
    require(table == [0x476ff50, 0x476fe80, COMPUTE, COMPUTE], 'factory vtable')
    out['factory_methods'] = [im.exact_fde(pc) for pc in table]
    scalar(0x47725b7, 0x458d18, .02)
    fixed(0x4772728, '41807f5800751e')
    scalar(0x477272f, 0x459490, .5)
    scalar(0x477274d, 0x459538, .25)
    for pc in (0x4772655, 0x47727f5):
        rip(pc, 'ff15', 0x64dfb50)
    for pc in (0x47726dd, 0x4772869):
        call(pc, 0x476b250)
    for pc in (0x4772715, 0x47728a1):
        fixed(pc, 'f20f1003')
    call(0x4772914, 0x1548bb0, 0x64e1020)
    fixed(0x477291a, '48c7450001000000f20f10442420f20f114508c6855c02000001')

    for pc in (0x4e450f8, 0x4e451d3):
        call(pc, 0x4f24a80)
    for pc in (0x4e47a7c, 0x4e47b9b):
        call(pc, 0x4f152a0)
    call(0x4f24af8, 0x4fc0160)
    call(0x4f1532c, 0x4fcac10)
    span(0x4fc01b5, 0x4fc0730)
    span(0x4fcac68, 0x4fcafd8)
    fixed(0x4fc01bc, '498b87a806000089c183e108c1e9034883f8f0')
    call(0x4fc01e0, 0x5bb1a60, 0x64e0fd8)
    fixed(0x4fc01e8, '488d4810f0490fb10e75e3')
    for pc in (0x4fc0362, 0x4fcac68):
        fixed(pc, '4181bf2801000000ca9a3b')
    fixed(0x4fc0486, '498b9f180100004885db0f84')
    fixed(0x4fc0505, '4c39eb4c0f47eb807c240e004c0f45eb4c29e9480f42ce')
    rip(0x4fc054b, 'f20f5e0d', 0x458d50)
    fixed(0x458d50, struct.pack('<d', 1e9))
    fixed(0x4fc0594, '48c7c0f0fffffff0490fc106')
    call(0x4fc0704, 0x4771f70, 0x64e7058)
    call(0x4fcaca3, 0x5bb2440, 0x64e0ff0)
    fixed(0x4fcad0c, '4883f9014883d100807c246000b801000000480f44c1')
    fixed(0x4fcad22, '49878718010000498d87a80600004889442410b90800000031c0'
                     'f0490fb18fa80600000f85ce02000031c049878718010000')
    fixed(0x4fcae59, 'f0480fb10f')
    call(0x4fcaf9a, 0x47718a0, 0x64e70a0)
    span(*im.exact_fde(0x476f260))
    span(*im.exact_fde(0x4771f70))
    span(*im.exact_fde(0x47718a0))
    fixed(0x4772061, 'f20f1041f0f20f58c3')
    rip(0x4772106, 'f20f100d', 0x459090)
    fixed(0x459090, struct.pack('<d', float(2**64)))
    fixed(0x477210e, '48ffc648c7c2ffffffff480f45d6488951e8')
    fixed(0x4772138, 'f20f1041f8f20f5fc3')
    call(0x47718cf, 0x154ce40, 0x64e0008)
    fixed(0x47718d5, '488b8bc80000004885c90f95c220c280fa01')

    for pc in (0x4fc070a, 0x4fcafaf):
        fixed(pc, '498dbf200b0000')
    for pc in (0x4fc072a, 0x4fcafd2):
        call(pc, COUNT, 0x64eb1a8)
    call(0x4770d94, 0x1629690, 0x64e0990)
    fixed(0x4770e5e, '488b4b104839c87604488943104839c8')
    fixed(0x7e1450, b'profiled_rw_lock_increment')
    fixed(0x453530, struct.pack('<dd', .01, .05))
    fixed(0x4770e94, '488d7c2418488d742440')
    call(0x4770e9e, RESET)
    fixed(0x4770ea3, '488b431848ffc048c7c1ffffffff480f45c848894b18')
    fixed(0x4780441, '440fb677204180fe010f855c030000')
    call(0x478045b, 0x5c842e0)
    fixed(0x4780465, '498b0748c7401800000000')
    call(0x4780475, 0x5c842e0)
    call(0x478079b, 0x1547530, 0x64e1010)
    out['native_mutations'] = mutations
    return out


def reference(item, offset):
    obj, _, sec, _ = item
    (name,) = [symbol[0] for i, _, _, symbol in obj.rela(sec) if i == offset]
    return name.removeprefix('.text.').removeprefix('unlikely.')


def built(directory):
    release = directory / 'release'
    deps = release / 'deps'
    stem, = (p.name for p in deps.glob('lock_profiles-????????????????')
             if p.samefile(release / 'lock-profiles'))
    group = [Object(p) for p in sorted(deps.glob(stem+'.net_utils-*.o'))]
    access = select(group, 'net_utils..rw_lock..Access', 0)
    acquire = select(group, 'Rules7acquire', 0)
    compute = select(group, 'Rules7compute', 0)
    count = select(group, 'MinuteCounter9increment', 0)
    # Both builds retain all four qualified functions. Inlining the two
    # maps changes the layout of the unmatched computation factory only.
    mode, borrowed, owned = {725: (55, 77, 521), 1194: (61, 86, 983)}[len(compute[3])]
    require(reference(compute, mode) == reference(acquire, 42) == access[1], 'access formatter')
    require(reference(access, 55) == reference(compute, borrowed), 'borrowed Display')
    require(reference(acquire, 25) == reference(compute, owned), 'owned Display')
    return {ACCESS: access, SLICE: select(group, reference(access, 55), 0),
            STRING: select(group, reference(compute, owned), 0), COUNT: count,
            ACQUIRE: acquire, COMPUTE: compute, RESET: select(group, reference(count, 527), 0)}


def qualify(im, pc, target, item, rows):
    obj, name, sec, code = item
    comparison = compare(code, target, rows)
    require(comparison['relocation_qualified'], f'function mismatch {pc:#x}')
    bindings = []
    for operand, reloc in zip(OPERANDS[pc], obj.rela(sec), strict=True):
        at, kind, _, (symbol, *_) = reloc

        def check(data):
            address = signed(data, at) if kind == 22 else displacement(pc, data, at)
            require(address == operand, f'operand {pc:#x}+{at}')

        check(target)
        reject(check, target, at)
        entry = bind(im, pc, target, obj, sec, reloc, [obj])
        if kind == 22:
            require('7context7CONTEXT' in symbol, 'Tokio runtime context')
            reject(lambda data: compare(code, data, rows), target, at-1)
        bindings.append(entry)
    # Corrupt every compared instruction byte independently.
    excluded = {i for row in rows for i in range(row['offset']-(3 if row['kind'] == 22 else 0),
                                                row['offset']+4)}
    require(len(excluded) == comparison['relocation_bytes'], 'relocation mask')
    for i in set(range(len(code))) - excluded:
        reject(lambda b: require(compare(code, b, rows)['relocation_qualified'], 'opcode'), target, i)
    return comparison, bindings


def replay(directory):
    im = load_image()
    im.read = lambda va, n: im.blob[im.offset(va):im.offset(va)+n]
    im.imports = {}
    out = observe(im)
    chunks, total = [], 0
    for pc, item in built(directory).items():
        obj, name, sec, code = item
        _, end = im.exact_fde(pc)
        target = im.read(pc, end-pc)
        rows = [dict(offset=i, kind=k, addend=a) for i, k, a, _ in obj.rela(sec)]
        record = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                      source_body_sha256=sha(code), source_offset=total, source_size=len(code),
                      symbol=stable(name), relocations=rows, comparison=None)
        if pc in OPERANDS:
            for row in rows:
                if row['kind'] == 22:
                    row['relaxation'] = 'gottpoff-ie-le'
            record['comparison'], record['bindings'] = qualify(im, pc, target, item, rows)
        else:
            require(len(code) != len(target), 're-evaluate prior mismatch')
        out['records'].append(record)
        chunks.append(code.hex()+'\n')
        total += len(code)
    return out, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, source = replay(args.directory)
    compute, = (r for r in report['records'] if r['start'] == COMPUTE)
    reset, = (r for r in report['records'] if r['start'] == RESET)
    # The post-delay-recorder link changes the unmatched reset body only.
    # Keep the original and inlined reports byte-for-byte reproducible.
    layouts = {(725, 1056): '', (1194, 1056): 'inlined-', (725, 1080): 'delay-'}
    layout = compute['source_size'], reset['source_size']
    require(layout in layouts, f'unreviewed lock profile layout {layout}')
    prefix = layouts[layout]
    for filename, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', source)]:
        filename = prefix + filename
        if args.write:
            (HERE / filename).write_text(data, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == data, filename+' differs')
    print(SHA256, len(report['calls']), 'calls,', report['native_mutations'], 'native mutations')
    for r in report['records']:
        c = r['comparison']
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              (c['raw_equal_bytes'], c['non_relocation_bytes'],
               c['non_relocation_difference_offsets']) if c else 'extent mismatch')
