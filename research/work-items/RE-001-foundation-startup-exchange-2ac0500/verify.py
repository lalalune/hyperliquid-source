"""Compare the four-stage cancellation and its enclosing drops to node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
ROOT, END, TABLE = 0x2ac0500, 0x2ac0703, 0x603d7c
CYCLE, DEADLINE, DELAY = 0x2a94e10, 0x2a991a0, 0x2a9e950
WALL, MONO, FREE, PANIC = 0x64dfdc8, 0x64dfdb8, 0x64df4a0, 0x64df4c0
TIMER, RESUME, OPEN = 0x2abc7e0, 0x63f0a50, 0x2ab9750
SLOTS = {WALL: (0x5ce8da0, 'dep::Wall'), MONO: (0x5ce86d0, 'dep::Mono'),
         FREE: (0x635de30, '_rjem_sdallocx'), PANIC: (0x1680cab, 'panic_in_cleanup')}
LEAVES = {0x2a9e630: ('Dial', 174), 0x2aaa0e0: ('ReadHeader', 141),
          0x2ac5520: ('Write', 160), 0x2aa8ca0: ('Payload', 141),
          TIMER: ('Timer', 136), OPEN: ('Open', 184), 0x2ac6e40: ('Stream', 280),
          0x2a9d0a0: ('Transfer', 455), 0x2aa3f90: ('TransferStep', 124)}
EDGES = {
    ROOT: [TABLE, 0x2a9e630, 0x2aaa0e0, WALL, 0x2ac5520, FREE, 0x2aa8ca0,
           FREE, OPEN, MONO, TIMER, TIMER, RESUME, PANIC, FREE, FREE, OPEN, PANIC, RESUME],
    CYCLE: [WALL, 0x2ac6e40, ROOT, MONO, TIMER, 0x2a9d0a0, DEADLINE, 0x2aa3f90,
            FREE, TIMER, PANIC, FREE, RESUME],
    DEADLINE: [ROOT, WALL, MONO, TIMER, TIMER, PANIC, DELAY, RESUME, PANIC],
    DELAY: [WALL, MONO, TIMER, TIMER, RESUME, PANIC],
}
LABELS = {CYCLE: '6cyclex', DEADLINE: '8Deadline', ROOT: '4op_x', DELAY: '5Delay'}


def select(path):
    selected = {}
    for obj in map(c.Obj, sorted(path.glob('app.app.*rcgu.o'))):
        for fn in obj.funcs:
            if 'drop_in_place' not in fn[0]:
                continue
            for va, tag in LABELS.items():
                if tag in fn[0]:
                    if not (va not in selected and fn[4] == 0 and obj.bytes(fn[3]) == fn[1]):
                        raise AssertionError()
                    selected[va] = obj, fn
                    break  # Deadline also mentions the operation as a type parameter.
    if not (selected.keys() == LABELS.keys()):
        raise AssertionError()
    return selected


def jump_table(t, obj, fn, s):
    idx = s['st_shndx']
    if not (obj.sections[idx].name == '.rodata.'+fn[0] and s['st_value'] == 0):
        raise AssertionError()
    if not (obj.bytes(idx) == bytes(16)):
        raise AssertionError()
    if not (sorted(obj.relocs[idx]) == [0, 4, 8, 12]):
        raise AssertionError()
    target = t.read(TABLE, 16)
    expected = [0x2ac052a, 0x2ac05ca, 0x2ac054d, 0x2ac0584]
    for i, dst in enumerate(expected):
        off = 4*i
        k, sym, add = obj.relocs[idx][off]
        if not (k == 2 and sym['st_shndx'] == fn[3] and sym['st_value'] == 0):
            raise AssertionError()
        if not (ROOT+add-off == dst):
            raise AssertionError()
        print('state', i+3, 'PC32', off, add, target[off:off+4].hex(), hex(dst))

    def valid(buf):
        return len(buf) == 16 and [TABLE+x for x in struct.unpack('<4i', buf)] == expected

    if not (valid(target) and not valid(target[4:]+target[:4])):
        raise AssertionError()
    for i in range(16):
        altered = bytearray(target)
        altered[i] ^= 1
        if not (not valid(altered)):
            raise AssertionError()


def controls(t, code, body, rows):
    def qualified(buf):
        return len(buf) == len(body) and c.byte_progress.compare(body, buf, rows)['relocation_qualified']

    def bound(buf):
        return qualified(buf) and all(resolve(ROOT, buf, r['offset']) == dst
                                      for r, dst in zip(rows, EDGES[ROOT], strict=True))

    if not (bound(code) and not any(map(bound, (code[1:], code+b'\0', t.read(ROOT+1, len(code)))))):
        raise AssertionError()
    for i in range(len(code)):
        altered = bytearray(code)
        altered[i] ^= 1
        if not (not bound(bytes(altered))):
            raise AssertionError()
    for row, dst in zip(rows, EDGES[ROOT], strict=True):
        i = row['offset']
        alt = {2: TABLE+4, 9: MONO if dst == WALL else WALL, 4: OPEN if dst == TIMER else TIMER}
        redirect = code[:i]+struct.pack('<i', alt[row['type']]-ROOT-i-4)+code[i+4:]
        if not (qualified(redirect) and not bound(redirect)):
            raise AssertionError()
    peers = [a for a in t.bylen[len(body)] if 0x28182e0 <= a < 0x372eed0]
    if not ([a for a in peers if qualified(t.read(a, len(body)))] == [ROOT]):
        raise AssertionError()
    print(len(peers), 'same-length lane FDEs, one match. Rejected 515 flips, 19 redirects, shift and length errors')


def compare(t, frames, directory):
    selected = select(directory/'outlined')
    for va in (CYCLE, DEADLINE, DELAY, ROOT):
        obj, fn = selected[va]
        frame, body = frames[va], fn[1]
        if not (frame['end'] == t.fde[va] == va+len(body)):
            raise AssertionError()
        code = t.read(va, len(body))
        rows = c.rows_for(fn)
        stats = c.byte_progress.compare(body, code, rows)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        lsda = unwind(t, frame, obj, fn)
        print(hex(va), len(body), stats['raw_equal_bytes'], 'raw', digest(body),
              hex(frame['fde']), hex(frame['lsda']), len(lsda)//2, 'LSDA bytes')
        for row, (off, kind, s, add), dst in zip(rows, fn[2], EDGES[va], strict=True):
            if not (add == -4 and resolve(va, code, off) == dst):
                raise AssertionError()
            if dst == TABLE:
                if not (kind == 2):
                    raise AssertionError()
                jump_table(t, obj, fn, s)
                label = obj.sections[s['st_shndx']].name
            else:
                key = symbol(obj, s)
                label, = c.demangle([key])
                if dst in selected:
                    other, sub = selected[dst]
                    if not (kind == 4 and key == sub[0] and obj is other and s['st_shndx'] == sub[3]):
                        raise AssertionError()
                elif dst in SLOTS:
                    address, token = SLOTS[dst]
                    if not (kind == 9 and t.rel[dst] == address and token in label):
                        raise AssertionError()
                elif dst in LEAVES:
                    token, length = LEAVES[dst]
                    if not (kind == 4 and t.fde[dst] == dst+length and 'app::'+token+' as' in label):
                        raise AssertionError()
                else:
                    if not (kind == 4 and dst == RESUME and label == '_Unwind_Resume'):
                        raise AssertionError()
            row['symbol'] = label
            print(off, kind, add, hex(dst), hex(t.rel.get(dst, 0)), label)

    if not (va == ROOT and frame['end'] == END and stats['raw_equal_bytes'] == 441):
        raise AssertionError()
    controls(t, code, body, rows)
    for mode, expected in [('omit', [7]), ('shift', [321, 502])]:
        variant = select(directory/mode)
        for helper in (CYCLE, DEADLINE, DELAY):
            if not (variant[helper][1][1] == selected[helper][1][1]):
                raise AssertionError()
        bad = variant[ROOT][1]
        mismatch = c.byte_progress.compare(bad[1], code, c.rows_for(bad))
        if not (mismatch['non_relocation_difference_offsets'] == expected):
            raise AssertionError()
        print(mode, len(bad[1]), digest(bad[1]), mismatch['raw_equal_bytes'], expected)
    record = dict(start=ROOT, end=END, offset=0, component='foundation', dependency='rust-core',
                  symbol='Startup exchange '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                  target_body_sha256=digest(code), relocations=rows, exception_table=lsda,
                  destinations=list(map(hex, EDGES[ROOT])), **stats,
                  **{k: frame[k] for k in ('cie', 'fde', 'lsda')})
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[record])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


def callers(t):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, sites in [(CYCLE, [0x2a94f22]), (DEADLINE, [0x2a991ab]),
                          (0x2aaa170, [0x2aaa199, 0x2aaa1a5])]:
        code = t.read(parent, t.fde[parent]-parent)
        ins = {i.address: i for i in decoder.disasm(code, parent)}
        for addr in sites:
            i = ins[addr]
            if not (i.bytes[0] in (0xe8, 0xe9) and resolve(addr, i.bytes, 1) == ROOT):
                raise AssertionError()
            print(hex(parent), hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)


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
    frames = {f["start"]: f for f in fs}
    for va in LABELS:
        if not (cies[frames[va]["cie"]]["personality_slot"] == 0x64efa28):
            raise AssertionError()
    first, second = [compare(t, frames, d) for d in args.dirs]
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
