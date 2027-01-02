"""Static node #115 reset comparison for the first of two adjacent maps."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import capstone
import elftools

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-text-builders-2dacee0'))
from builders import c, check_cie, fde_extents, helper, imported, linked, sha, unwind
from builders import FREE, PANIC, RESUME, FIXED

# Reset -> tree, row slice, tree iterator step, value cleanup, tree remainder,
# nested tree, nested deque, row cleanup, adjacent reset, caller triples.
CASES = {
    0x2db0900: (0x246f2a0, 0x24b0770, 0x24470d0, 0x24302a0, 0x2436390,
                0x246eb60, 0x24fe5d0, 0x24af660, 0x2db0a10,
                [(0x28cd7a0, 0x28cec84, 0xf30, 'r12')]),
    0x4dc0ac0: (0x5248f40, 0x57ddb50, 0x51d9ff0, 0x51b9150, 0x51c0a20,
                0x5247b50, 0x585ae70, 0x57dca10, 0x4dc08e0,
                [(0x538cd30, 0x538e223, 0xf30, 'r13'), (0x5397b50, 0x5399043, 0x1aa0, 'r13')]),
}
FLAGS = ('rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type staticlib '
         '--emit=obj -Copt-level=3 -Coverflow-checks=true -Clto=thin -Cllvm-args=-inline-threshold=225').split()


def build(units):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        shutil.copyfile(HERE/'probe.rs', Path(tmp)/'probe.rs')
        subprocess.run(FLAGS + [f'-Ccodegen-units={units}', 'probe.rs'], cwd=tmp, check=True)
        return {fn[0]: (obj, fn) for path in sorted(Path(tmp).glob('probe.probe.*.o'))
                for obj in [c.Obj(path)] for fn in obj.funcs}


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
    if name == 'reset':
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
        if not (body[146:168] == body[231:253]):
            raise AssertionError()
    return info


def run(t, frames):
    primary = build(6)
    alternate = build(2)
    obj, fn = primary['reset']
    raw = fn[1]
    tree_symbol, rows_symbol = [r[2].name for r in fn[2][:2]]
    if not ('BTreeMap' in tree_symbol and 'drop_in_place' in rows_symbol):
        raise AssertionError()
    if not (all(fn[2][j][2].name == rows_symbol for j in (2, 4))):
        raise AssertionError()
    [tree_drop] = [s for s in alternate if 'drop_in_place' in s and 'BTreeMap' in s and 'probe..State' in s]
    if not (primary[tree_drop][1][2][0][2].name == tree_symbol):
        raise AssertionError()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for a, (tree, part, step, value, rest, nested, deque, row, next_map, sites) in CASES.items():
        calls = []
        for caller, site, offset, reg in sites:
            if not (caller <= site-23 and site+5 <= frames[caller]['end']):
                raise AssertionError()
            ops = list(cs.disasm(t.read(caller, site+5-caller), caller))
            if not ([(i.mnemonic, i.op_str) for i in ops[-5:]] == [
                ('lea', f'rdi, [{reg} + {offset-248:#x}]'), ('call', hex(a)),
                ('add', f'{reg}, {offset:#x}'), ('mov', f'rdi, {reg}'), ('call', hex(next_map))]):
                raise AssertionError()
            calls.append([hex(caller), hex(ops[-4].address), t.read(ops[-5].address, site+5-ops[-5].address).hex()])
        targets = [tree, part, part, FREE, part, FREE, PANIC, RESUME]
        info = compare(t, frames, (obj, fn), a, targets)
        other = next(x for x in CASES if x != a)
        if not (linked(other, t.read(other, len(raw)), info['relocations']) != targets):
            raise AssertionError()
        branches = compare(t, frames, alternate[tree_drop], tree, [step, value, step, rest, RESUME, PANIC])
        slices = compare(t, frames, primary[rows_symbol], part, [FREE, nested, deque, FREE, row, RESUME, PANIC])
        misses = [helper(t, *alternate['reset'], a), helper(t, *primary[tree_symbol], tree)]
        if not (all(x['status'] == 'length' for x in misses)):
            raise AssertionError()
        rows.append(dict(start=a, end=t.fde[a], symbol='L1Map reset with nested 64-byte vote rows',
                         component='foundation', dependency=None, callers=calls, offset=0,
                         body_sha256=sha(raw), target_body_sha256=info['target'], raw_equal_bytes=info['raw'],
                         relocations=info['relocations'], unwind=info['unwind'], tree_two_units=branches,
                         slice_six_units=slices, misses=misses))
    return raw, rows


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    t = c.Target()
    imported(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    print('node115', c.SHA, 'Python', sys.version.split()[0], 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(*FLAGS, '-Ccodegen-units={6,2} probe.rs')
    raw, rows = run(t, frames)
    if not ((raw, rows) == run(t, frames)):
        raise AssertionError()
    print('Both builds agree in each profile.')
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['raw_equal_bytes'], '/', len(raw),
              'LSDA', r['unwind']['lsda_hex'], 'calls', r['callers'])
        for item in (r, r['tree_two_units'], r['slice_six_units']):
            print(item['symbol'], [f['destination'] for f in item['relocations']])
            if 'raw' in item:
                print(item['raw'], '/', item['compiled'], 'outside', item['outside'])
        print('two-unit reset and six-unit tree misses', r['misses'])
    doc = dict(target_sha256=c.SHA, crate='probe', windows_total=2, unique_bodies=1, bytes_total=len(raw)*2,
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', raw), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
