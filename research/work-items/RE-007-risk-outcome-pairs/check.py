"""Check the two #115 outcome pair-list serializers, including their four record calls."""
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

SIZE = 1976
TARGETS = {
    0x413f570: ("OutcomeSpec", 0x3c04e50, 0x3c04aa0),
    0x415b170: ("OutcomeEntry", 0x3c03250, 0x3c02f50),
}

def cfi(path, starts):
    rows = []
    active = False
    with subprocess.Popen(['readelf', '-wF', path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line or ' CIE ' in line:
                m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
                active = False
                if m:
                    base, end = (int(i, 16) for i in m.groups())
                    active = base in starts and end-base == SIZE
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
    require(t.fde_extent(0x3d33340) == 552 and
            elf.rodata(t, 0x459f58, 4) == b'sots' and
            t.read(0x3d333e1, 7) == b'\x48\x8d\x35' + struct.pack('<i', 0x459f58-0x3d333e8) and
            t.read(0x3d3340a, 5) == b'\xe8' + struct.pack('<i', 0x415b170-0x3d3340f), 'sots caller')
    print('0x3d33340 sots', t.read(0x3d333e1, 46).hex())
    dyn = t.secs['.rela.dyn']
    links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
    for slot, fn in [(0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                     (0x64df520, 0x1681da0), (0x64df498, 0x141e264), (0x6481ff8, 0x43ec7e)]:
        require(links[slot] == (8, fn), 'dynamic binding')
        print(hex(slot), 'RELATIVE', hex(fn))
    loc = struct.unpack('<QII', elf.rodata(t, 0x6481ff8 + 8, 16))
    require(loc == (61, 525, 17) and elf.rodata(t, 0x43ec7e, 61).endswith(b'/rmp-serde/src/encode.rs'), 'Location')
    print('rmp-serde/src/encode.rs', loc)


def destinations(direct, buffered):
    return [0x3d50270, 0x64df480, 0x3d50270, 0x41ce7d0, 0x3d50270, 0x3d517e0,
            0x64df4a0, direct, 0x41d3f60, 0x41ced00, 0x3d50540, 0x3d51450,
            0x64df4a0, buffered, 0x41d4150, 0x64df4a0, 0x64df4a0, 0x43bd910,
            0x41acea0, 0x64df4a0, 0x6481ff8, 0x64df520, 0x64df498, 0x64df4a0,
            0x64df4a0, 0x63f0a50]


def compare(va, body, dst, rel, want):
    require(len(body) == len(dst) == SIZE and len(rel) == len(want), 'extent or field count')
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
    print('RE-007-risk-outcome-pairs', elf.TARGET_SHA256)
    check_bindings(t)
    funcs, rows = {}, []
    for path in sorted((args.build/'release/deps').glob('risk_outcome_pairs-*.risk_outcome_pairs.*.rcgu.o')):
        obj = elf.functions(path.read_bytes())
        if any(len(b) == SIZE for b, r in obj.values()):
            rows.extend(cfi(path, {0}))
        for name, item in obj.items():
            if 'collect_seq' in name:
                require(name not in funcs, 'duplicate build')
            funcs[name] = item
    target_rows = cfi(elf.TARGET, TARGETS)
    require(len(target_rows) == len(rows) == 2 and len(rows[0]) > 5 and
            all(r == rows[0] for r in rows + target_rows), 'CFI')
    print('relative CFI x2', rows[0])
    records, bodies, helpers = [], bytearray(), {}
    for va, (model, direct, buffered) in TARGETS.items():
        [(symbol, (body, rel))] = [(n, item) for n, item in funcs.items() if 'collect_seq' in n
                                   and any(model+'$GT$9serialize' in x['symbol'] for x in item[1])]
        require(t.fde_extent(va) == SIZE, 'FDE')
        dst = t.read(va, SIZE)
        want = destinations(direct, buffered)
        result, resolved = compare(va, body, dst, rel, want)
        for r, dest in zip(resolved, want):
            pos = r['offset']
            kind = 2 if dest == 0x6481ff8 else 9 if dest >= 0x64df480 else 4
            require((r['kind'], r['width'], r['addend']) == (kind, 4, -4), 'RELA')
            opcode = {2: b'\x48\x8d\x3d', 4: b'\xe8', 9: b'\xff\x15'}[kind]
            require(body[pos-len(opcode):pos] == opcode, f'opcode {pos}')
            name = r['symbol'].removeprefix('.text.')
            require(helpers.setdefault(dest, name) == name, 'inconsistent name')
        for pos in range(SIZE+1):
            damaged = bytearray(dst)
            if pos == SIZE:
                damaged = t.read(va+1, SIZE)
            else:
                damaged[pos] ^= 1
            try:
                compare(va, body, bytes(damaged), rel, want)
            except ValueError:
                continue
            raise ValueError(f'missed change at {pos}')
        print(hex(va), symbol, result['raw_equal_bytes'], 'raw equal, 1872 unmasked equal, 1976 edits and shift rejected')
        print('target', dst.hex())
        records.append(dict(id=f'node115-risk-outcome-pairs-{va:x}', label=f'rmp-serde collect_seq u64 to {model}',
                            symbol=symbol, start=va, end=va+SIZE, body_length=SIZE, source_offset=len(bodies),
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
    children = Path('research/work-items/RE-007-risk-settled-rmp/records.json')
    known = {r['start']: r for r in json.loads(children.read_bytes())['records']}
    for model, a, b in TARGETS.values():
        for addr in (a, b):
            require(helpers[addr] in funcs and model+'$GT$9serialize' in helpers[addr], 'wrong nested type')
            child, fields = funcs[helpers[addr]]
            require(elf.sha(child) == known[addr]['source_body_sha256'], 'nested object body')
            links = elf.resolve(fields, t.read(addr, len(child)), addr)
            projection = lambda rows: [(r['offset'], r['width'], r['kind'], r['addend'], r['resolved'])
                                      for r in rows]
            require(projection(links) == projection(known[addr]['relocations']), 'nested fields')
            print(hex(addr), 'nested body and', len(links), 'field bindings reproduced')
    doc = dict(component='risk', target_sha256=elf.TARGET_SHA256, records=records)
    for name, data in [('bodies.bin', bodies), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, elf.sha(data))


if __name__ == '__main__':
    main()
