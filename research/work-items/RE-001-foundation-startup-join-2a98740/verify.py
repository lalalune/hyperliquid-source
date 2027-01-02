"""Compare two startup-future families in #115, preserving their distinct edges."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import c, digest, eh_frame_records, resolve, symbol, unwind

HERE = Path(__file__).resolve().parent
ENTRY, SETUP, WAIT = 0x2a98740, 0x2a93ba0, 0x2aafb80
OTHER, INLINE = 0x2c826a0, 0x2c95d40
STATE, COPY = 0x2ac3a80, 0x2ca6e30
ERROR, SMALL = 0x2aaf620, 0x2c95a80
START, CAP, PAIR = 0x2ac2bf0, 0x2a9fba0, 0x2abaac0
PANIC, RESUME, FREE = 0x64df4c0, 0x63f0a50, 0x64df4a0
A, B, LOCAL, MONO, WALL = 0x64e7220, 0x64e7250, 0x64e5be0, 0x64dfdb8, 0x64dfdc8
GOT = {PANIC: (0x1680cab, 'panic_in_cleanup'), FREE: (0x635de30, '_rjem_sdallocx'),
       A: (0x5a8eef0, 'dep::Config'), B: (0x5a8cdb0, 'dep::Remote'),
       LOCAL: (0x5a8b8e0, 'dep::Local'), MONO: (0x5ce86d0, 'dep::Mono'),
       WALL: (0x5ce8da0, 'dep::Wall')}
TABLES = {0x6033ec: 6, 0x6037cc: 20}
LEAVES = {0x2aa3e30: 'app::Wait', 0x2c8f290: 'app::Wait', 0x2abc7e0: 'app::Timer',
          0x2ca0790: 'app::Timer', 0x2ac2050: 'app::Start', 0x2a93270: 'app::Owners',
          0x2abca20: 'app::Block', RESUME: '_Unwind_Resume'}
EDGES = {
    ENTRY: [0x6033ec, A, B, START, SETUP, CAP, LOCAL, FREE, B, A, FREE, PAIR,
            B, RESUME, RESUME, B, A, RESUME, PANIC],
    SETUP: [WAIT, FREE, STATE, FREE, STATE, PANIC, RESUME],
    OTHER: [INLINE, FREE, COPY, FREE, COPY, PANIC, RESUME],
    WAIT: [WALL, 0x2aa3e30, MONO, 0x2abc7e0, ERROR, FREE, 0x2abc7e0, PANIC, ERROR, FREE, RESUME],
    INLINE: [WALL, 0x2c8f290, MONO, 0x2ca0790, FREE, FREE, FREE, 0x2ca0790,
             PANIC, SMALL, FREE, RESUME],
    START: [0x2ac2050, FREE, B, A, A, RESUME, PANIC, RESUME],
    PAIR: [LOCAL, FREE, FREE, RESUME],
    CAP: [STATE, 0x2a93270, A, 0x2abca20, 0x2a93270, A, 0x2abca20, RESUME, PANIC],
    ERROR: [0x6037cc, FREE, FREE, FREE], SMALL: [FREE, FREE],
}
TOKENS = {ENTRY: '5entry', SETUP: '5setup', OTHER: '5setup', WAIT: '4wait',
          INLINE: '4wait', START: '7startup', CAP: '7Capture', PAIR: '8JoinPair',
          STATE: '3F13E', COPY: '3F13E', ERROR: '9NodeError', SMALL: '9NodeError'}
NEW = {ENTRY, SETUP, WAIT, OTHER, INLINE}


def xrefs(t):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, sites in [
        (0x2a973a0, {0x2a973ff: ENTRY}),
        (0x2b41b70, {0x2b41dec: SETUP, 0x2b4261c: 0x2b3aba0, 0x2b42726: ENTRY,
                     0x2b430c4: SETUP, 0x2b43117: ENTRY}),
        (0x2adce40, {0x2add291: WAIT, 0x2ade994: WAIT}),
        (0x2c85400, {0x2c8554e: OTHER}),
        (0x2cc1120, {0x2cc12ab: OTHER, 0x2cc3330: INLINE, 0x2cc4458: INLINE}),
    ]:
        code = t.read(parent, t.fde[parent] - parent)
        ins = {i.address: i for i in decoder.disasm(code, parent)}
        for pc, dest in sites.items():
            i = ins[pc]
            if not (i.bytes[0] == 0xe8 and resolve(pc, i.bytes, 1) == dest):
                raise AssertionError()
            print(hex(parent), hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
        if parent == 0x2b41b70:
            if not (ins[0x2b42621].op_str == 'qword ptr [rbx + 0x3f0], rax'):
                raise AssertionError()
            if not (ins[0x2b42697].op_str == 'qword ptr [rax + 0x20]'):
                raise AssertionError()
    if not (t.rel[0x6449fb0 + 32] == 0x2b18da0):
        raise AssertionError()
    call, = decoder.disasm(t.read(0x2a98802, 3), 0x2a98802)
    if not ((call.mnemonic, call.op_str) == ('call', 'qword ptr [rax + 0x20]')):
        raise AssertionError()


def select(directory, addresses):
    result = {}
    for o in map(c.Obj, sorted(directory.glob('app.app.*rcgu.o'))):
        for fn in o.funcs:
            if 'drop_in_place' not in fn[0]:
                continue
            for va in addresses:
                if TOKENS[va] not in fn[0] or (va in (STATE, COPY) and '3Box' not in fn[0]):
                    continue
                if not (va not in result and fn[4] == 0 and o.bytes(fn[3]) == fn[1]):
                    raise AssertionError()
                result[va] = o, fn
    if not (result.keys() == set(addresses)):
        raise AssertionError()
    return result


def jump_table(t, o, fn, sec, va, base):
    n = TABLES[base]
    if not (o.bytes(sec) == bytes(4*n) and sorted(o.relocs[sec]) == list(range(0, 4*n, 4))):
        raise AssertionError()
    raw = t.read(base, 4*n)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = {i.address for i in decoder.disasm(t.read(va, len(fn[1])), va)}
    for off, (kind, s, add) in sorted(o.relocs[sec].items()):
        if not (kind == 2 and s['st_shndx'] == fn[3] and s['st_value'] == 0):
            raise AssertionError()
        dest = va + add - off
        if not (dest in starts and dest == base + struct.unpack_from('<i', raw, off)[0]):
            raise AssertionError()
        print(hex(base+off), 'PC32', add, hex(dest))
    print('table', hex(base), raw.hex())


def controls(va, code, body, rows):
    def matches(candidate):
        return (len(candidate) == len(body)
                and c.byte_progress.compare(body, candidate, rows)['relocation_qualified']
                and all(resolve(va, candidate, r['offset']) == d
                        for r, d in zip(rows, EDGES[va], strict=True)))
    if not (matches(code)):
        raise AssertionError()
    if not (not any(map(matches, [code[1:], code + b'\0', code[1:] + b'\0']))):
        raise AssertionError()
    for i in range(len(body)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not matches(bytes(changed))):
            raise AssertionError()
    for r, dest in zip(rows, EDGES[va], strict=True):
        i = r['offset']
        other = SETUP if dest != SETUP else OTHER
        altered = code[:i] + struct.pack('<i', other-va-i-4) + code[i+4:]
        if not (c.byte_progress.compare(body, altered, rows)['relocation_qualified']):
            raise AssertionError()
        if not (not matches(altered)):
            raise AssertionError()
    print('rejected', len(body), 'bit flips,', len(rows), 'redirects, shift and both extent errors')


def compare(t, cies, frames, directory):
    pool, windows, helpers, offsets = bytearray(), [], [], {}
    for mode, group in [('outlined', [SETUP, ENTRY, WAIT, START, PAIR, CAP, ERROR, STATE]),
                        ('inlined', [OTHER, INLINE, SMALL, COPY])]:
        selected = select(directory/mode, group)
        for va in group:
            o, fn = selected[va]
            body, frame = fn[1], frames[va]
            if not (frame['end'] == t.fde[va] == va + len(body)):
                raise AssertionError()
            code = t.read(va, len(body))
            rows = c.rows_for(fn)
            stats = c.byte_progress.compare(body, code, rows)
            if not (stats['relocation_qualified']):
                raise AssertionError((hex(va), stats))
            if va in (STATE, COPY):
                # Two previously registered Box drops. Only check the source identity and bytes.
                if not (digest(body) == '9ccffa65e4d4f4ac5772cc8802ab300b813e29254fdc6a449de5d81f06c8af15'):
                    raise AssertionError()
            else:
                for row, (off, kind, s, add), dst in zip(rows, fn[2], EDGES[va], strict=True):
                    if not (add == -4 and resolve(va, code, off) == dst):
                        raise AssertionError()
                    key = symbol(o, s)
                    label, = c.demangle([key])
                    if dst in TABLES:
                        if not (kind == 2 and s['st_value'] == 0):
                            raise AssertionError()
                        jump_table(t, o, fn, s['st_shndx'], va, dst)
                        label = 'jump table ' + hex(dst)
                    elif dst in GOT:
                        address, token = GOT[dst]
                        if not (kind == 9 and t.rel[dst] == address and token in label):
                            raise AssertionError()
                    elif dst in selected:
                        obj, sub = selected[dst]
                        if not (kind == 4 and key == sub[0] and obj is o and s['st_shndx'] == sub[3]):
                            raise AssertionError()
                    else:
                        if not (kind == 4 and LEAVES[dst] in label and (dst == RESUME or dst in t.fde)):
                            raise AssertionError()
                    row['symbol'] = label
                    print(hex(va), off, kind, add, hex(dst), hex(t.rel.get(dst, 0)), label)
            entry = dict(start=va, end=frame['end'], mode=mode, body_sha256=digest(body),
                         target_body_sha256=digest(code), fde=frame['fde'], cie=frame['cie'], **stats)
            if va not in (ERROR, SMALL):
                if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
                    raise AssertionError()
                entry.update(lsda=frame['lsda'], exception_table=unwind(t, frame, o, fn))
            print(mode, hex(va), hex(frame['fde']), hex(entry.get('lsda', 0)),
                  len(entry.get('exception_table', ''))//2, 'LSDA', len(body),
                  stats['raw_equal_bytes'], 'raw', len(rows), 'fields', digest(body))
            if va not in NEW:
                helpers.append(entry)
                continue
            controls(va, code, body, rows)
            if body not in offsets:
                offsets[body] = len(pool)
                pool.extend(body)
            entry.update(offset=offsets[body], component='foundation', dependency='rust-core',
                         symbol='Startup future cleanup '+c.demangle([fn[0]])[0],
                         relocations=rows, destinations=list(map(hex, EDGES[va])))
            windows.append(entry)
    if not (len(offsets) == 4 and len(pool) == 1362):
        raise AssertionError()
    if not (windows[0]['offset'] == windows[3]['offset']):
        raise AssertionError()
    shifted = select(directory/'shift', [ENTRY, SETUP])
    bad = shifted[ENTRY][1]
    diff = c.byte_progress.compare(bad[1], t.read(ENTRY, 513), c.rows_for(bad))
    if not (diff['non_relocation_difference_offsets'] == [
        8, 112, 116, 247, 252, 256, 260, 286, 290, 314, 369, 374, 417, 439, 443, 469, 473, 497]):
        raise AssertionError()
    print('u8 mode', digest(bad[1]), diff['non_relocation_difference_offsets'])
    small = shifted[SETUP][1][1]
    short = select(directory/'omit_option', [WAIT])[WAIT][1][1]
    if not (len(small) == 174 and len(short) == 278):
        raise AssertionError()
    print('u16 vector', len(small), digest(small), 'omit Option root', len(short), digest(short))
    total = sum(w['end']-w['start'] for w in windows)
    raw = sum(w['raw_equal_bytes'] for w in windows)
    fields = sum(len(w['relocations']) for w in windows)
    print(len(windows), 'FDEs', total, 'bytes', raw, 'raw', total-4*fields, 'stable', fields, 'fields')
    doc = dict(target_sha256=c.SHA, windows_total=len(windows), bytes_total=total,
               raw_equal_bytes=raw, windows=windows, uncredited_helpers=helpers)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t = c.Target()
    print(c.SHA)
    xrefs(t)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    first, second = [compare(t, cies, frames, d) for d in args.dirs]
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
