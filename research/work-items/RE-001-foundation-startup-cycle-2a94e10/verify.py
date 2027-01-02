"""Rebuild and validate the drop at 0x2a94e10, never running the probe."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
ROOT = 0x2a94e10
END = 0x2a9500b
EDGES = [
    (0x64dfdc8, 'dep::Wall', 0x5ce8da0),
    (0x2ac6e40, 'app::Stream', None),
    (0x2ac0500, 'app::Exchange as', None),
    (0x64dfdb8, 'dep::Mono', 0x5ce86d0),
    (0x2abc7e0, 'app::Timer', None),
    (0x2a9d0a0, 'app::Transfer as', None),
    (0x2a991a0, 'app::ExchangeStep', None),
    (0x2aa3f90, 'app::TransferStep', None),
    (0x64df4a0, '_rjem_sdallocx', 0x635de30),
    (0x2abc7e0, 'app::Timer', None),
    (0x64df4c0, 'panic_in_cleanup', 0x1680cab),
    (0x64df4a0, '_rjem_sdallocx', 0x635de30),
    (0x63f0a50, '_Unwind_Resume', None),
]


def callers(t):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, sites in [(0x2ac2050, [0x2ac2086]), (0x2af45f0, [0x2af4d3e, 0x2af6057, 0x2af618e])]:
        code = t.read(parent, t.fde[parent]-parent)
        ins = {i.address: i for i in decoder.disasm(code, parent)}
        for addr in sites:
            i = ins[addr]
            if not (i.bytes[0] == 0xe8 and resolve(addr, i.bytes, 1) == ROOT):
                raise AssertionError()
            print(hex(parent), hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
        if parent == 0x2ac2050:
            if not (ins[0x2ac2076].op_str == 'byte ptr [rbx + 0x10b8], 3'):
                raise AssertionError()
            if not (ins[0x2ac207f].op_str == 'rdi, [rbx + 0xb8]'):
                raise AssertionError()


def select(directory):
    (obj, fn), = [(o, fn) for o in map(c.Obj, sorted(directory.glob('app.app.*rcgu.o')))
                  for fn in o.funcs if '5cycle' in fn[0] and 'drop_in_place' in fn[0]]
    if not (fn[4] == 0 and obj.bytes(fn[3]) == fn[1] and len(fn[1]) == END-ROOT):
        raise AssertionError()
    return obj, fn


def controls(t, code, body, rows):
    def qualified(candidate):
        return (len(candidate) == len(body)
                and c.byte_progress.compare(body, candidate, rows)['relocation_qualified'])

    def bound(candidate):
        return qualified(candidate) and all(
            resolve(ROOT, candidate, row['offset']) == dst
            for row, (dst, _, _) in zip(rows, EDGES, strict=True))

    if not (bound(code)):
        raise AssertionError()
    if not (not any(map(bound, [code[1:], code+b'\0', t.read(ROOT+1, len(code))]))):
        raise AssertionError()
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not bound(bytes(changed))):
            raise AssertionError()
    for row, (dst, _, slot) in zip(rows, EDGES, strict=True):
        other = next(a for a, _, s in EDGES if a != dst and bool(s) == bool(slot))
        i = row['offset']
        alternative = code[:i] + struct.pack('<i', other-ROOT-i-4) + code[i+4:]
        if not (qualified(alternative) and not bound(alternative)):
            raise AssertionError()
    peers = [a for a in t.bylen[len(body)] if 0x28182e0 <= a < 0x372eed0]
    if not ([a for a in peers if qualified(t.read(a, len(body)))] == [ROOT]):
        raise AssertionError()
    print(len(peers), 'same-size lane FDEs, one match. Rejected 507 flips, 13 redirects, shift and both lengths')


def compare(t, frame, directory):
    obj, fn = select(directory/'outlined')
    code, body = t.read(ROOT, END-ROOT), fn[1]
    rows = c.rows_for(fn)
    for row, (off, kind, s, add), (dst, token, address) in zip(rows, fn[2], EDGES, strict=True):
        name, = c.demangle([symbol(obj, s)])
        if not (token in name and add == -4 and resolve(ROOT, code, off) == dst):
            raise AssertionError()
        if address is None:
            if not (kind == 4 and (dst in t.fde or name == '_Unwind_Resume')):
                raise AssertionError()
        else:
            if not (kind == 9 and t.rel[dst] == address):
                raise AssertionError()
        row['symbol'] = name
        print(off, kind, add, hex(dst), hex(address or 0), name)
    stats = c.byte_progress.compare(body, code, rows)
    if not (stats['relocation_qualified'] and stats['raw_equal_bytes'] == 465):
        raise AssertionError()
    lsda = unwind(t, frame, obj, fn)
    if not (len(lsda) == 144):
        raise AssertionError()
    print(hex(ROOT), hex(frame['fde']), hex(frame['lsda']), '72 LSDA bytes')
    controls(t, code, body, rows)
    _, bad = select(directory/'larger')
    mismatch = c.byte_progress.compare(bad[1], code, c.rows_for(bad))
    if not (mismatch['non_relocation_difference_offsets'] == [236, 237, 329]):
        raise AssertionError()
    print('larger capture', digest(bad[1]), mismatch['non_relocation_difference_offsets'])
    record = dict(start=ROOT, end=END, offset=0, component='foundation', dependency='rust-core',
                  symbol='Startup cycle '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                  target_body_sha256=digest(code), relocations=rows, exception_table=lsda,
                  destinations=[hex(d) for d, _, _ in EDGES], **stats,
                  **{k: frame[k] for k in ('cie', 'fde', 'lsda')})
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[record])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', type=Path, nargs=2)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = c.Target()
    print(c.SHA)
    callers(t)
    cies, fs = eh_frame_records(t.raw)
    frame, = [f for f in fs if f['start'] == ROOT]
    if not (frame['end'] == t.fde[ROOT] == END):
        raise AssertionError()
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    first, second = [compare(t, frame, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))


if __name__ == '__main__':
    main()
