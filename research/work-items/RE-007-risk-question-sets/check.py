"""Compare both compiled question-set serializers to their #115 FDEs. Run from repo root."""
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

O, SO = 0x4666160, 0x4644880
SIZE = 1313
DEST = {
    "serialize_key": 0x4713ba0, "4next": 0x37c4aa0, "memcpy": 0x64df508,
    "do_reserve_and_handle": 0x43bd910, "5write": 0x3d169d0,
    "5panic": 0x64df730, "panic_const_add_overflow": 0x64df520,
    "panic_const_sub_overflow": 0x64df848,
}
DATA = {1130: 0x7db8e6, 1137: 0x6493ad0, 1290: 0x6493860, 1303: 0x6493890}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def references(t):
    for key, site, dest in [(b'o', 0x3c0c2b6, O), (b'so', 0x3c0c2dc, SO),
                            (b'o', 0x3c03ce1, SO)]:
        lea = site - (18 if site == 0x3c0c2dc or site == 0x3c03ce1 else 15)
        op = t.read(lea, 7)
        addr = lea + 7 + int.from_bytes(op[3:], 'little', signed=True)
        require(op[:3] == b'\x48\x8d\x35' and elf.rodata(t, addr, len(key)) == key, "key")
        require(t.read(lea+10, 5) == b'\xba' + struct.pack('<I', len(key)), "length")
        require(t.read(site, 5) == b'\xe8' + struct.pack('<i', dest-site-5), "call")
        print(hex(lea), t.read(lea, site+5-lea).hex(), key, hex(dest))
    dyn = t.secs['.rela.dyn']
    links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
    for addr, line, col in [(0x6493ad0, 664, 42), (0x6493860, 1979, 9), (0x6493890, 1989, 9)]:
        require(links[addr] == (8, 0x449ad3), "path relocation")
        require(struct.unpack('<QII', elf.rodata(t, addr+8, 16)) == (59, line, col), "Location")
        path = elf.rodata(t, 0x449ad3, 59)
        require(path.endswith(b'/serde_json/src/ser.rs'), "path")
        print(hex(addr), path[-21:], line, col)
    require(elf.rodata(t, 0x7db8e6, 40) == b'internal error: entered unreachable code', "panic")
    for slot, fn in [(0x64df520, 0x1681da0), (0x64df730, 0x1680e60), (0x64df848, 0x1681e40)]:
        require(links[slot] == (8, fn), "panic GOT")
        print(hex(slot), "RELATIVE", hex(fn))
    info, addend = links[0x64df508]
    sym = t.secs['.dynsym']['addr'] + (info >> 32)*24
    off, = struct.unpack('<I', elf.rodata(t, sym, 4))
    require(info & 0xffffffff == 6 and addend == 0 and
            elf.rodata(t, t.secs['.dynstr']['addr'] + off, 7) == b'memcpy\0', "memcpy")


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


def compare(start, body, dst, rel):
    require(len(body) == len(dst) == SIZE and len(rel) == 24, "extent/relocations")
    result = elf.bp.compare(body, dst, elf.strip(rel))
    require(result["relocation_qualified"], "unmasked bytes")
    for row in elf.resolve(rel, dst, start):
        off, sym = row['offset'], row['symbol']
        if off in DATA:
            expected, kind = DATA[off], 2
        else:
            expected, = [addr for key, addr in DEST.items() if key in sym]
            kind = 9 if expected >= 0x64df000 else 4
        require((row['kind'], row['addend'], row['width']) == (kind, -4, 4), "RELA")
        require(int(row['resolved'], 16) == expected, "binding")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t = elf.Target()
    print(HERE.name, elf.TARGET_SHA256)
    references(t)
    symbols, built_cfi = {}, []
    for path in sorted((args.build/'release/deps').glob('risk_question_sets-*.risk_question_sets.*.rcgu.o')):
        funcs = elf.functions(path.read_bytes())
        if any(len(b) == SIZE for b, r in funcs.values()):
            built_cfi.extend(cfi(path, {0}))
        for name, item in funcs.items():
            if "serialize_entry" in name or "Question" in name:
                require(name not in symbols, "ambiguous object")
                symbols[name] = item
    target_cfi = cfi(elf.TARGET, {O, SO})
    require(len(target_cfi) == len(built_cfi) == 2 and len(target_cfi[0]) > 5 and
            all(rows == target_cfi[0] for rows in target_cfi + built_cfi), "CFI")
    print("CFI equal x2", target_cfi[0])

    def calls(parent):
        rel, = [r for n, (b, r) in symbols.items() if f'..{parent}$GT$9serialize' in n]
        return [x['symbol'] for x in rel if x['symbol'] in symbols and len(symbols[x['symbol']][0]) == SIZE]

    first, second = calls('Question')
    require(first != second and calls('QuestionSpec') == [second], "parent binding")
    records, bodies = [], bytearray()
    for va, sym, label in [(O, first, 'Question.o'), (SO, second, 'Question.so / QuestionSpec.o')]:
        require(t.fde_extent(va) == SIZE, "FDE")
        body, rel = symbols[sym]
        dst = t.read(va, SIZE)
        result = compare(va, body, dst, rel)
        for name, pos in [('opcode', 0), ('iterator target', 268), ('panic data', 1130)]:
            corrupt = bytearray(dst)
            corrupt[pos] ^= 1
            try:
                compare(va, body, bytes(corrupt), rel)
            except ValueError as exc:
                print(hex(va), 'rejected', name, exc)
            else:
                raise ValueError(name)
        require(not elf.bp.compare(body, t.read(va+1, SIZE), elf.strip(rel))['relocation_qualified'], "shift")
        print(hex(va), sym, result['raw_equal_bytes'], 'raw equal, shifted boundary rejected')
        print('target', dst.hex())
        compare(va, body, dst, rel)
        records.append(dict(id=f'node115-risk-question-sets-{va:x}', label=label+' pretty JSON set entry',
                            symbol=sym, start=va, end=va+SIZE, body_length=SIZE, source_offset=len(bodies),
                            target_body_sha256=elf.sha(dst), source_body_sha256=elf.sha(body),
                            raw_equal_bytes=result['raw_equal_bytes'], relocations=rel,
                            non_relocation_difference_offsets=result['non_relocation_difference_offsets']))
        bodies.extend(body)
    doc = dict(component='risk', target_sha256=elf.TARGET_SHA256, records=records)
    for name, data in [('bodies.bin', bodies), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, elf.sha(data))


if __name__ == '__main__':
    main()
