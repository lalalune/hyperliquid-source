"""Compare the four-stage cancellation and its enclosing drops to node #115."""
import argparse
import hashlib
import json
import re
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
                    assert va not in selected and fn[4] == 0 and obj.bytes(fn[3]) == fn[1]
                    selected[va] = obj, fn
                    break  # Deadline also mentions the operation as a type parameter.
    assert selected.keys() == LABELS.keys()
    return selected


def jump_table(t, obj, fn, s):
    idx = s['st_shndx']
    assert obj.sections[idx].name == '.rodata.'+fn[0] and s['st_value'] == 0
    assert obj.bytes(idx) == bytes(16)
    assert sorted(obj.relocs[idx]) == [0, 4, 8, 12]
    target = t.read(TABLE, 16)
    expected = [0x2ac052a, 0x2ac05ca, 0x2ac054d, 0x2ac0584]
    for i, dst in enumerate(expected):
        off = 4*i
        k, sym, add = obj.relocs[idx][off]
        assert k == 2 and sym['st_shndx'] == fn[3] and sym['st_value'] == 0
        assert ROOT+add-off == dst
        print('state', i+3, 'PC32', off, add, target[off:off+4].hex(), hex(dst))

    def valid(buf):
        return len(buf) == 16 and [TABLE+x for x in struct.unpack('<4i', buf)] == expected

    assert valid(target) and not valid(target[4:]+target[:4])
    for i in range(16):
        altered = bytearray(target)
        altered[i] ^= 1
        assert not valid(altered)


def controls(t, code, body, rows):
    def qualified(buf):
        return len(buf) == len(body) and c.byte_progress.compare(body, buf, rows)['relocation_qualified']

    def bound(buf):
        return qualified(buf) and all(resolve(ROOT, buf, r['offset']) == dst
                                      for r, dst in zip(rows, EDGES[ROOT], strict=True))

    assert bound(code) and not any(map(bound, (code[1:], code+b'\0', t.read(ROOT+1, len(code)))))
    for i in range(len(code)):
        altered = bytearray(code)
        altered[i] ^= 1
        assert not bound(bytes(altered))
    for row, dst in zip(rows, EDGES[ROOT], strict=True):
        i = row['offset']
        alt = {2: TABLE+4, 9: MONO if dst == WALL else WALL, 4: OPEN if dst == TIMER else TIMER}
        redirect = code[:i]+struct.pack('<i', alt[row['type']]-ROOT-i-4)+code[i+4:]
        assert qualified(redirect) and not bound(redirect)
    peers = [a for a in t.bylen[len(body)] if 0x28182e0 <= a < 0x372eed0]
    assert [a for a in peers if qualified(t.read(a, len(body)))] == [ROOT]
    print(len(peers), 'same-length lane FDEs, one match. Rejected 515 flips, 19 redirects, shift and length errors')


def compare(t, frames, directory):
    selected = select(directory/'outlined')
    for va in (CYCLE, DEADLINE, DELAY, ROOT):
        obj, fn = selected[va]
        frame, body = frames[va], fn[1]
        assert frame['end'] == t.fde[va] == va+len(body)
        code = t.read(va, len(body))
        rows = c.rows_for(fn)
        stats = c.byte_progress.compare(body, code, rows)
        assert stats['relocation_qualified']
        lsda = unwind(t, frame, obj, fn)
        print(hex(va), len(body), stats['raw_equal_bytes'], 'raw', digest(body),
              hex(frame['fde']), hex(frame['lsda']), len(lsda)//2, 'LSDA bytes')
        for row, (off, kind, s, add), dst in zip(rows, fn[2], EDGES[va], strict=True):
            assert add == -4 and resolve(va, code, off) == dst
            if dst == TABLE:
                assert kind == 2
                jump_table(t, obj, fn, s)
                label = obj.sections[s['st_shndx']].name
            else:
                key = symbol(obj, s)
                label, = c.demangle([key])
                if dst in selected:
                    other, sub = selected[dst]
                    assert kind == 4 and key == sub[0] and obj is other and s['st_shndx'] == sub[3]
                elif dst in SLOTS:
                    address, token = SLOTS[dst]
                    assert kind == 9 and t.rel[dst] == address and token in label
                elif dst in LEAVES:
                    token, length = LEAVES[dst]
                    assert kind == 4 and t.fde[dst] == dst+length and 'app::'+token+' as' in label
                else:
                    assert kind == 4 and dst == RESUME and label == '_Unwind_Resume'
            row['symbol'] = label
            print(off, kind, add, hex(dst), hex(t.rel.get(dst, 0)), label)

    assert va == ROOT and frame['end'] == END and stats['raw_equal_bytes'] == 441
    controls(t, code, body, rows)
    for mode, expected in [('omit', [7]), ('shift', [321, 502])]:
        variant = select(directory/mode)
        for helper in (CYCLE, DEADLINE, DELAY):
            assert variant[helper][1][1] == selected[helper][1][1]
        bad = variant[ROOT][1]
        mismatch = c.byte_progress.compare(bad[1], code, c.rows_for(bad))
        assert mismatch['non_relocation_difference_offsets'] == expected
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
            assert i.bytes[0] in (0xe8, 0xe9) and resolve(addr, i.bytes, 1) == ROOT
            print(hex(parent), hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)


def main():
    check_manifest()
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', type=Path, nargs=2)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t = c.Target()
    print(c.SHA)
    callers(t)
    cies, fs = eh_frame_records(t.raw)
    frames = {f["start"]: f for f in fs}
    for va in LABELS:
        assert cies[frames[va]["cie"]]["personality_slot"] == 0x64efa28
    first, second = [compare(t, frames, d) for d in args.dirs]
    assert first == second
    for name, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, digest(data))


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == '__main__':
    main()
