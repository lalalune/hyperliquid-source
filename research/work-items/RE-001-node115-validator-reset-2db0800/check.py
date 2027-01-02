"""RE-001 #3906. L1Map resets after validator action cleanup in two placements."""
import json
from pathlib import Path
import sys

import capstone
import elftools

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-text-builders-2dacee0'))
from builders import c, check_cie, fde_extents, helper, imported, linked, sha, unwind
from builders import FREE, PANIC, RESUME, FIXED

CASES = {
    0x2db0800: (0x2501c10, 0x2481cc0, (0x24b5c60, 0x24b4bf0, 0x24abc50, 0x24b21e0),
                (0x24448a0, 0x2439e00, 0x2438de0, 0x2434fc0),
                [(0x28cd7a0, 0x28cf603, 'r12', 0x4058)]),
    0x4dc0bd0: (0x5858d10, 0x5251430, (0x57e4a50, 0x57e3450, 0x57d8d90, 0x57df660),
                (0x51dd6e0, 0x51c6e80, 0x51c5470, 0x51bf670),
                [(0x538cd30, 0x538ec28, 'r13', 0x4058), (0x5397b50, 0x5399a48, 'r13', 0x4bc8)]),
}


def compare(t, frames, pair, a, targets):
    obj, fn = pair
    name, raw, rel, idx, off = fn
    if not (not off and len(raw) == len(obj.bytes(idx))):
        raise AssertionError()
    if not (t.fde[a] == frames[a]['end'] == a+len(raw)):
        raise AssertionError()
    info = helper(t, obj, fn, a)
    if not (info['status'] == 'qualified'):
        raise AssertionError()
    body = t.read(a, len(raw))
    fields = c.rows_for(fn)
    if not (linked(a, body, fields) == targets):
        raise AssertionError()
    for field, (pos, k, s, add), dest in zip(fields, rel, targets, strict=True):
        if not (k == (9 if dest in (FREE, PANIC) else 4) and add == -4):
            raise AssertionError()
        if not (raw[pos:pos+4] == bytes(4)):
            raise AssertionError()
        if dest in FIXED:
            if not (s.name.endswith(FIXED[dest])):
                raise AssertionError()
        else:
            if not (dest in frames):
                raise AssertionError()
        field['destination'] = hex(dest)
    frame = unwind(t, obj, fn, frames[a])
    frame['cie_hex'] = check_cie(t, obj, fn, frames[a])
    info.update(symbol=name, relocations=fields, unwind=frame)
    for shift in (-1, 1):
        if not (not c.byte_progress.compare(raw, t.read(a+shift, len(raw)), fields)['relocation_qualified']):
            raise AssertionError()
    holes = {r['offset']+i for r in fields for i in range(4)}
    for i in range(len(raw)):
        bad = bytearray(body)
        bad[i] ^= 1
        if not (c.byte_progress.compare(raw, bad, fields)['relocation_qualified'] == (i in holes)):
            raise AssertionError()
        if i in holes:
            if not (linked(a, bad, fields) != targets):
                raise AssertionError()
    print(hex(a), hex(t.fde[a]), name, sha(raw), sha(body), info['raw'], info['outside'])
    print('destinations', list(map(hex, targets)), 'LSDA', frame['lsda_hex'])
    return info


def run(t, frames, directory):
    objects = [c.Obj(p) for p in sorted(directory.glob('vote_maps_probe.vote_maps.*.rcgu.o'))]

    def find(test):
        [entry] = [(o, f) for o in objects for f in o.funcs if test(f[0])]
        return entry

    obj, fn = find(lambda s: s.endswith('11reset_votes'))
    raw = fn[1]
    dq, tree = [find(lambda s: s == fn[2][i][2].name) for i in (0,2)]
    for pair, label in [(dq, 'VecDeque'), (tree, 'IntoIter')]:
        s = pair[1][0]
        if not (label in s and 'ValidatorL1VoteAction' in s and '4Vote' in s):
            raise AssertionError()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for a, (ring, it, ring_calls, tree_calls, sites) in CASES.items():
        calls = []
        for caller, site, reg, offset in sites:
            if not (caller <= site-10 and site+5 <= frames[caller]['end']):
                raise AssertionError()
            ops = list(cs.disasm(t.read(caller, site+5-caller), caller))
            if not ([(i.mnemonic, i.op_str) for i in ops[-3:]] == [
                ('add', f'{reg}, {offset:#x}'), ('mov', f'rdi, {reg}'), ('call', hex(a))]):
                raise AssertionError()
            calls.append([hex(caller), hex(site), t.read(site-10, 15).hex()])
        print('callers', calls)
        targets = [ring, FREE, it, FREE, RESUME]
        info = compare(t, frames, (obj, fn), a, targets)
        body = t.read(a, len(raw))
        if not (body[148:170] == body[212:234]):
            raise AssertionError()
        if not (body[102:109] == body[197:204] == bytes.fromhex('4969f730010000')):
            raise AssertionError()
        other = next(x for x in CASES if x != a)
        if not (linked(other, t.read(other, len(raw)), info['relocations']) != targets):
            raise AssertionError()
        k, v, rest, slice_drop = ring_calls
        left = compare(t, frames, dq, ring, [k, v, k, v, v, PANIC, rest, PANIC, v, PANIC,
                                            rest, slice_drop, RESUME, PANIC, PANIC])
        step, key, val, tail = tree_calls
        right = compare(t, frames, tree, it, [step, key, val, step, val, PANIC, tail, RESUME, PANIC])
        rows.append(dict(start=a, end=t.fde[a], symbol='L1Map reset over 304-byte validator vote rows',
                         component='foundation', dependency=None, callers=calls, offset=0,
                         body_sha256=sha(raw), target_body_sha256=info['target'], raw_equal_bytes=info['raw'],
                         relocations=info['relocations'], unwind=info['unwind'], iterator=right, deque=left))
    return raw, rows


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    t = c.Target()
    imported(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    print('node115', c.SHA, 'Python', sys.version.split()[0], 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    raw, rows = run(t, frames, Path(sys.argv[1]))
    doc = dict(target_sha256=c.SHA, crate='vote_maps', windows_total=2, unique_bodies=1,
               bytes_total=len(raw)*2, raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', raw), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
