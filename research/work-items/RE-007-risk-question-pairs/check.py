"""Compare the #115 Question, sqts and sotq pair serializers and their calls."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-007-risk-set-rmp")
from check import elf, require

TARGETS = {0x415e620: ("Question", 1957), 0x412d100: ("sotq", 1840),
           0x413e790: ("QuestionSpec", 1243)}


def cfi(path, starts, size):
    rows = []
    active = False
    with subprocess.Popen(['readelf', '-wF', path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line or ' CIE ' in line:
                m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
                active = False
                if m:
                    base, end = (int(i, 16) for i in m.groups())
                    active = base in starts and end-base == size
                    if active:
                        rows.append([])
            elif active and line.strip():
                fields = line.split()
                if fields[0] == "LOC":
                    rows[-1].append(fields)
                elif re.fullmatch('[0-9a-f]{16}', fields[0]):
                    rows[-1].append([int(fields[0], 16)-base, *fields[1:]])
        require(proc.wait() == 0, "readelf")
    return rows


def check_bindings(t):
    dyn = t.secs['.rela.dyn']
    links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
    for slot, fn in [(0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                     (0x64df520, 0x1681da0), (0x64df498, 0x141e264), (0x6481ff8, 0x43ec7e)]:
        require(links[slot] == (8, fn), 'dynamic binding')
        print(hex(slot), 'RELATIVE', hex(fn))
    loc = struct.unpack('<QII', elf.rodata(t, 0x6481ff8 + 8, 16))
    require(loc == (61, 525, 17) and elf.rodata(t, 0x43ec7e, 61).endswith(b'/rmp-serde/src/encode.rs'), 'Location')
    print('rmp-serde/src/encode.rs', loc)


def destinations(model):
    if model == 'QuestionSpec':
        return [0x3d50270, 0x64df480, 0x3d50270, 0x43bd910, 0x3d50270, 0x3d517e0,
                0x3c03730, 0x41d3f60, 0x3d51450, 0x3c03900, 0x41d4150, 0x43bd910,
                0x41acea0, 0x64df4a0, 0x6481ff8, 0x64df520, 0x64df498, 0x64df4a0,
                0x63f0a50]
    direct, buffered = (0x3c0bfe0, 0x3c0c360) if model == "Question" else (0x3d517e0, 0x3d51450)
    return [0x3d50270, 0x64df480, 0x3d50270, 0x41ce7d0, 0x3d50270, 0x3d517e0,
            0x64df4a0, direct, 0x41d3f60, 0x41ced00, 0x3d50540, 0x3d51450,
            0x64df4a0, buffered, 0x41d4150, 0x64df4a0, 0x64df4a0, 0x43bd910,
            0x41acea0, 0x64df4a0, 0x6481ff8, 0x64df520, 0x64df498, 0x64df4a0,
            0x64df4a0, 0x63f0a50]


def compare(va, body, dst, rel, want):
    require(len(body) == len(dst) and len(rel) == len(want), 'extent or field count')
    result = elf.bp.compare(body, dst, elf.strip(rel))
    require(result['relocation_qualified'], 'unmasked difference')
    resolved = elf.resolve([dict(x) for x in rel], dst, va)
    require([int(x['resolved'], 16) for x in resolved] == want, 'binding')
    return result, resolved


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t = elf.Target()
    print('RE-007-risk-question-pairs', elf.TARGET_SHA256)
    check_bindings(t)
    funcs, units = {}, {}
    for path in sorted((args.build/'release/deps').glob('risk_set_rmp-*.risk_set_rmp.*.rcgu.o')):
        obj = elf.functions(path.read_bytes())
        for name, item in obj.items():
            if 'collect_seq' in name:
                require(name not in funcs, 'duplicate build')
            funcs[name] = item
            units[name] = path
    require(t.fde_extent(0x3d33340) == 552, 'history parent')
    require(elf.rodata(t, 0x45a140, 4) == b'sotq', 'field')
    require(elf.rodata(t, 0x459f00, 4) == b'sqts', 'field')
    require(t.read(0x3d33485, 7) == bytes.fromhex('498d9690000000'), 'sqts +144')
    for site, op, dest in [(0x3d33426, b'\x48\x8d\x35', 0x45a140),
                           (0x3d33450, b'\xe8', 0x412d100),
                           (0x3d33467, b'\x48\x8d\x35', 0x459f00),
                           (0x3d33494, b'\xe8', 0x413e790)]:
        raw = t.read(site, len(op)+4)
        require(raw == op + struct.pack('<i', dest-site-len(raw)), 'history reference')
        print(hex(site), raw.hex(), '->', hex(dest))
    require(t.read(0x3d33444, 4) == bytes.fromhex('498d5648'), 'sotq +72')
    records, bodies, helpers = [], bytearray(), {}
    for va, (model, size) in TARGETS.items():
        [(symbol, (body, rel))] = [
            (n, item) for n, item in funcs.items()
            if 'collect_seq' in n and len(item[0]) == size
            and (model == 'sotq' or any(model+'$GT$9serialize' in x['symbol'] for x in item[1]))
        ]
        require(t.fde_extent(va) == size, 'FDE')
        rows = cfi(units[symbol], {0}, size)
        target_rows = cfi(elf.TARGET, {va}, size)
        print("All object FDEs with the same size in this unit", len(rows))
        require(len(target_rows) == 1 and rows and len(rows[0]) > 5 and
                all(r == rows[0] for r in rows + target_rows), 'CFI')
        print('relative CFI', rows[0])
        dst = t.read(va, size)
        want = destinations(model)
        result, resolved = compare(va, body, dst, rel, want)
        for r, dest in zip(resolved, want):
            pos = r['offset']
            kind = 2 if dest == 0x6481ff8 else 9 if dest >= 0x64df480 else 4
            require((r['kind'], r['width'], r['addend']) == (kind, 4, -4), 'RELA')
            opcode = {2: b'\x48\x8d\x3d', 4: b'\xe8', 9: b'\xff\x15'}[kind]
            require(body[pos-len(opcode):pos] == opcode, f'opcode {pos}')
            name = r['symbol'].removeprefix('.text.')
            require(helpers.setdefault(dest, name) == name, 'inconsistent name')
        if model != 'sotq':
            # Exchange both nested record writers, preserving opcodes and field widths.
            other = 'QuestionSpec' if model == 'Question' else 'Question'
            mismatch = dict(zip((0x3c0bfe0, 0x3c0c360), (0x3c03730, 0x3c03900)))
            if other == 'Question':
                mismatch = {b: a for a, b in mismatch.items()}
            swapped = bytearray(dst)
            for row, dest in zip(resolved, want):
                if dest in mismatch:
                    off = row['offset']
                    struct.pack_into('<i', swapped, off, mismatch[dest]-va-off-4)
            require(elf.bp.compare(body, bytes(swapped), elf.strip(rel))['relocation_qualified'], 'mask control')
            try:
                compare(va, body, bytes(swapped), rel, want)
            except ValueError as exc:
                require(str(exc) == 'binding', 'child control')
                print(model, 'rejects', other, 'callee pair with identical unmasked bytes')
            else:
                raise ValueError('accepted wrong children')
        for pos in range(size+1):
            damaged = bytearray(dst)
            if pos == size:
                damaged = t.read(va+1, size)
            else:
                damaged[pos] ^= 1
            try:
                compare(va, body, bytes(damaged), rel, want)
            except ValueError:
                continue
            raise ValueError(f'missed change at {pos}')
        print(hex(va), symbol, result['raw_equal_bytes'], 'raw equal, ', size - 4*len(rel), 'unmasked equal,', size, 'edits and shift rejected')
        print('target', dst.hex())
        records.append(dict(id=f'node115-risk-question-pairs-{va:x}', label=f'rmp-serde collect_seq {model} pairs',
                            symbol=symbol, start=va, end=va+size, body_length=size, source_offset=len(bodies),
                            target_body_sha256=elf.sha(dst), source_body_sha256=elf.sha(body),
                            raw_equal_bytes=result['raw_equal_bytes'], relocations=resolved,
                            non_relocation_difference_offsets=[]))
        bodies.extend(body)
    require(len(set(helpers.values())) == len(helpers), 'inconsistent target')
    for dest, name in sorted(helpers.items()):
        if name not in funcs:
            continue
        b, r = funcs[name]
        size = t.fde_extent(dest)
        diff = None
        if size == len(b):
            diff = elf.bp.compare(b, t.read(dest, size), elf.strip(r))['non_relocation_difference_offsets']
        print('helper', hex(dest), name, 'built', len(b), 'target', size, 'differences', diff)
        if dest not in (0x41ce7d0, 0x41ced00, 0x3d517e0, 0x3d51450, 0x41d4150):
            require(diff == [], 'helper mismatch')
    for dest in (0x3c0bfe0, 0x3c0c360):
        require(helpers[dest] in funcs and 'Question$GT$9serialize' in helpers[dest], 'Question call')
    for dest in (0x3c03730, 0x3c03900):
        require(helpers[dest] in funcs and 'QuestionSpec$GT$9serialize' in helpers[dest], 'QuestionSpec call')
    doc = dict(component='risk', target_sha256=elf.TARGET_SHA256, records=records)
    for name, data in [('bodies.bin', bodies), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, elf.sha(data))


if __name__ == '__main__':
    main()
