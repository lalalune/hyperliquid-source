"""Compare #115 question-book MessagePack set writers and their call bindings."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-risk-question-entry"))
import verify as elf

SIZE = 589
# Target Question.o, Question.so, then call sites in Question and the four-field parent.
WRITERS = {
    "direct": (0x417c7e0, 0x4175b60, 0x3c0c143, 0x3c0c180, 0x3c03892),
    "buffered": (0x4151ca0, 0x4138f30, 0x3c0c4da, 0x3c0c517, 0x3c03a71),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def references(t):
    for first, second, a, b, c in WRITERS.values():
        for site, dest in [(a, first), (b, second), (c, second)]:
            op = t.read(site, 5)
            require(op == b'\xe8' + struct.pack('<i', dest-site-5), 'parent call')
            print(hex(site), op.hex(), '->', hex(dest))
    dyn = t.secs['.rela.dyn']
    links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
    for slot, fn in [(0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                     (0x64df520, 0x1681da0), (0x64df498, 0x141e264), (0x6481ff8, 0x43ec7e)]:
        require(links[slot] == (8, fn), 'dynamic binding')
        print(hex(slot), 'RELATIVE', hex(fn))
    loc = struct.unpack('<QII', elf.rodata(t, 0x6481ff8 + 8, 16))
    require(loc == (61, 525, 17) and elf.rodata(t, 0x43ec7e, 61).endswith(b'/rmp-serde/src/encode.rs'), 'Location')
    print('rmp-serde/src/encode.rs', loc)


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


def bindings(direct):
    return {
        149: ('write_array_len', 4, 0x3d50270 if direct else 0x3d50540),
        188: ('_rjem_malloc', 9, 0x64df480),
        308: ('Iterator$GT$4next', 4, 0x37c4aa0),
        335: ('write_uint', 4, 0x3d517e0 if direct else 0x3d51450),
        362: ('write_uint', 4, 0x3d51450),
        436: ('SerializeSeq$GT$3end', 4, 0x41acea0 if direct else 0x41acd70),
        481: ('_rjem_sdallocx', 9, 0x64df4a0),
        526: ('.data.rel.ro', 2, 0x6481ff8),
        532: ('panic_const_add_overflow', 9, 0x64df520),
        550: ('raw_vec12handle_error', 9, 0x64df498),
        577: ('_rjem_sdallocx', 9, 0x64df4a0),
        585: ('_Unwind_Resume', 4, 0x63f0a50),
    }


def compare(va, body, dst, rel, direct):
    want = bindings(direct)
    require(len(body) == len(dst) == SIZE, 'extent')
    require([x['offset'] for x in rel] == list(want), 'fields')
    result = elf.bp.compare(body, dst, elf.strip(rel))
    require(result['relocation_qualified'], 'unmasked difference')
    for row in elf.resolve(rel, dst, va):
        key, kind, addr = want[row['offset']]
        require((row['kind'], row['addend'], row['width']) == (kind, -4, 4), 'RELA')
        require(key in row['symbol'] and int(row['resolved'], 16) == addr, 'binding')
    return result


def controls(va, body, dst, rel, direct, t):
    # Include every masked field, as well as every opcode and immediate.
    for pos in range(SIZE):
        damaged = bytearray(dst)
        damaged[pos] ^= 1
        try:
            compare(va, body, bytes(damaged), rel, direct)
        except ValueError:
            continue
        raise ValueError(f'missed edit at {pos}')
    require(not elf.bp.compare(body, t.read(va+1, SIZE), elf.strip(rel))['relocation_qualified'], 'shift')
    other = WRITERS['buffered' if direct else 'direct'][0]
    diff = elf.bp.compare(body, t.read(other, SIZE), elf.strip(rel))['non_relocation_difference_offsets']
    require(diff == [205, 210, 220], 'config offsets')
    print(hex(va), '589 one-bit edits and +1 shift rejected, opposite writer differs at', diff)


def helpers(t, symbols, targets):
    matched = set()
    for name, va in sorted(targets.items()):
        name = name.removeprefix(".text.")
        if name not in symbols:
            continue
        body, rel = symbols[name]
        extent = t.fde_extent(va)
        diff = None
        if len(body) == extent:
            diff = elf.bp.compare(body, t.read(va, extent), elf.strip(rel))['non_relocation_difference_offsets']
        print('helper', hex(va), name, 'target', extent, 'built', len(body), 'unmasked differences', diff)
        if va in (0x3d50270, 0x3d50540, 0x41acea0, 0x41acd70):
            require(diff == [], 'array/end helper')
            matched.add(va)
    require(matched == {0x3d50270, 0x3d50540, 0x41acea0, 0x41acd70}, 'missing helper')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t = elf.Target()
    print(HERE.name, elf.TARGET_SHA256)
    references(t)
    symbols, rows = {}, []
    for path in sorted((args.build/'release/deps').glob('risk_set_rmp-*.risk_set_rmp.*.rcgu.o')):
        funcs = elf.functions(path.read_bytes())
        if any(len(b) == SIZE for b, r in funcs.values()):
            rows.extend(cfi(path, {0}))
        for name, item in funcs.items():
            if any(k in name for k in ('collect_seq', 'Question', 'write_array_len', '4next17h',
                                       'write_uint', 'SerializeSeq$GT$3end')):
                require(name not in symbols, 'ambiguous object')
                symbols[name] = item
    starts = {va for group in WRITERS.values() for va in group[:2]}
    target_rows = cfi(elf.TARGET, starts)
    require(len(target_rows) == len(rows) == 4 and len(rows[0]) > 5 and
            all(r == rows[0] for r in rows + target_rows), 'CFI')
    print('CFI equal x4', rows[0])

    def calls(parent, direct):
        [(size, rel)] = [(len(b), r) for n, (b, r) in symbols.items()
                                 if f'..{parent}$GT$9serialize' in n and (len(b) < 700) == direct]
        print(parent, 'built', size)
        return [x['symbol'] for x in rel if 'collect_seq' in x['symbol']]

    records, bodies, targets = [], bytearray(), {}
    for writer, (o, so, *sites) in WRITERS.items():
        direct = writer == 'direct'
        first, second = calls('Question', direct)
        require(calls('QuestionSpec', direct) == [second], 'parent binding')
        for va, sym, field in [(o, first, 'Question.o'), (so, second, 'Question.so / QuestionSpec.o')]:
            require(t.fde_extent(va) == SIZE, 'FDE')
            body, rel = symbols[sym]
            dst = t.read(va, SIZE)
            controls(va, body, dst, rel, direct, t)
            result = compare(va, body, dst, rel, direct)
            for row in rel:
                addr = int(row['resolved'], 16)
                require(targets.setdefault(row['symbol'], addr) == addr, 'inconsistent destination')
            print(hex(va), sym, result['raw_equal_bytes'], 'raw equal, 541/541 outside RELA')
            print('target', dst.hex())
            records.append(dict(id=f'node115-risk-set-rmp-{va:x}', label=f'rmp-serde collect_seq {writer} {field}',
                                symbol=sym, start=va, end=va+SIZE, body_length=SIZE, source_offset=len(bodies),
                                target_body_sha256=elf.sha(dst), source_body_sha256=elf.sha(body),
                                raw_equal_bytes=result['raw_equal_bytes'], relocations=rel,
                                non_relocation_difference_offsets=result['non_relocation_difference_offsets']))
            bodies.extend(body)
    require(len({r['symbol'] for r in records}) == 4 and len({r['source_body_sha256'] for r in records}) == 2,
            'four instances in two groups')
    helpers(t, symbols, targets)
    doc = dict(component='risk', target_sha256=elf.TARGET_SHA256, records=records)
    for name, data in [('bodies.bin', bodies), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, elf.sha(data))


if __name__ == '__main__':
    main()
