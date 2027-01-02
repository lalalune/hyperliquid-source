"""RE-001 #3906. Unsigned prefix and inclusive L1Map ranges, node #115."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-001-node115-range-2dbd7c0'
sys.path.insert(0, str(BASE))
from check import c, compare, data_check, fde_extents, frames_equal, resolve, sha

FLAGS = ('rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2024 --crate-name=probe '
         '--crate-type cdylib --emit=obj -Copt-level=3 -Coverflow-checks=true '
         '-Clto=thin -Ccodegen-units=5 probe.rs').split()
ROWS = [
    ('gossip', 0x4dce320, 0x5a5dbc0, 0x5a5e1a7, 0x4d39ef0, None, [0x57f2fb0, 0x57f2fb0, 0x57f2c40]),
    ('stake', 0x4dce480, 0x595e5c0, 0x595e796, 0x4d391b0, 0x912fe4, [0x57f35c0]),
    ('jailed', 0x4dce7b0, 0x595c3a0, 0x595c57f, 0x4d38fd0, 0x912fd4, [0x57f2b50]),
]


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in (BASE/'mymap.rs', HERE/'probe.rs'):
            shutil.copyfile(p, Path(tmp)/p.name)
        subprocess.run(FLAGS, check=True, cwd=tmp)
        return [c.Obj(p) for p in sorted(Path(tmp).glob('probe.probe.*.o'))]


def run(t, frames):
    objects = build()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def child(o, sym):
        unit, idx, off = resolve(objects, o, sym)
        [fn] = [f for f in unit.funcs if f[0] == sym.name and f[3:] == (idx, off)]
        return unit, fn

    result = {}
    for label, va, caller, site, tree, table, partitions in ROWS:
        if not (site+5 <= frames[caller]['end']):
            raise AssertionError()
        ops = list(cs.disasm(t.read(caller, site+5-caller), caller))
        if not (ops[-1].address == site and ops[-1].bytes == b'\xe8'+struct.pack('<i', va-site-5)):
            raise AssertionError()
        [(wrapper, export)] = [(o, f) for o in objects for f in o.funcs if f[0] == label]
        if not (export[1] == b'\xe9'+bytes(4)):
            raise AssertionError()
        obj, fn = child(wrapper, export[2][0][2])
        if not ('5range17' in fn[0] and 'L1Map' in fn[0]):
            raise AssertionError()
        fields = fn[2]
        if not ([k for _, k, _, _ in fields] == [4]*(1+len(partitions)) + [2, 9]):
            raise AssertionError()
        if not (all(y == -4 for _, _, _, y in fields)):
            raise AssertionError()
        info = compare(t, frames, obj, fn, va, [tree, *partitions, 0x64bb250, 0x64df570])
        info.update(symbol='L1Map u64 range for '+label, dependency=None, caller=hex(caller),
                    call_site=hex(site), caller_bytes=t.read(site-15, 20).hex(), controls=[],
                    location=data_check(t, objects, obj, fields[-2][2], 0x64bb250))
        result[va] = (info, fn[1])
        for dest, (_, _, sym, _) in zip(partitions, fields[1:-2], strict=True):
            unit, part = child(obj, sym)
            if not ('partition_point' in part[0] and not part[2]):
                raise AssertionError()
            if not (t.fde[dest] == frames[dest]['end'] == dest+len(part[1])):
                raise AssertionError()
            if not (part[1] == t.read(dest, len(part[1]))):
                raise AssertionError()
            eh = frames_equal(t, frames[dest], unit, part)
            info['controls'].append(dict(start=dest, length=len(part[1]), symbol=part[0],
                                         hash=sha(part[1]), unwind=eh))
        unit, search = child(obj, fields[0][2])
        if not ('find_leaf_edges_spanning_range' in search[0]):
            raise AssertionError()
        if table is None:
            code = t.read(tree, t.fde[tree]-tree)
            if not (len(search[1]) == len(code) == 1356):
                raise AssertionError()
            diff = c.byte_progress.compare(search[1], code, c.rows_for(search))
            miss = diff['non_relocation_difference_offsets']
            if not (miss and miss[0] == 11):
                raise AssertionError()
            info['tree_miss'] = dict(start=tree, source=sha(search[1]), target=sha(code),
                                     raw=diff['raw_equal_bytes'], count=len(miss), first=miss[:16])
            continue
        tr = compare(t, frames, unit, search, tree, [table])
        [(off, k, sym, add)] = search[2]
        if not ((off, k, add) == (157, 2, -4)):
            raise AssertionError()
        owner, tab, base = resolve(objects, unit, sym)
        if not (owner == unit and base == 0 and owner.bytes(tab) == bytes(16)):
            raise AssertionError()
        slots = owner.relocs[tab]
        if not (sorted(slots) == [0,4,8,12]):
            raise AssertionError()
        data = bytearray(16)
        landings = []
        instructions = {i.address for i in cs.disasm(search[1], tree)}
        for x, (kind, ref, y) in sorted(slots.items()):
            if not (kind == 2 and ref['st_shndx'] == search[3] and ref['st_value'] == 0):
                raise AssertionError()
            if not (tree+y-x in instructions):
                raise AssertionError()
            landings.append(y-x)
            struct.pack_into('<i', data, x, tree+y-table-x)
        if not (data == t.read(table, 16)):
            raise AssertionError()
        if not (data != t.read(0x912fd4 if table == 0x912fe4 else 0x912fe4, 16)):
            raise AssertionError()
        tr.update(symbol='BTreeMap find_leaf_edges_spanning_range for '+label, dependency='rust-alloc',
                  caller=hex(va), call_site=hex(va+fields[0][0]-1), table=data.hex(), landings=landings)
        result[tree] = (tr, search[1])
    return result


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    t = c.Target()
    print('node115', c.SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip(), *FLAGS)
    for p in [BASE/'mymap.rs', BASE/'check.py', HERE/'probe.rs']:
        print(p.relative_to(Path.cwd()), sha(p.read_bytes()))
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    if not (t.rel[0x64df570] == 0x16817e0 and 0x16817e0 in frames):
        raise AssertionError()
    entries = run(t, frames)
    if not (entries == run(t, frames)):
        raise AssertionError()
    print('Two clean builds agree.')
    rows, pool = [], bytearray()
    for a, (r, raw) in sorted(entries.items()):
        r.update(component='foundation', offset=len(pool))
        rows.append(r)
        pool.extend(raw)
        print(hex(a), hex(r['end']), r['symbol'], sha(raw), r['raw_equal_bytes'], r['outside'])
        print('bindings', [f['binding'] for f in r['relocations']])
        if 'controls' in r:
            print('raw partitions', [(hex(x['start']), x['length']) for x in r['controls']])
        if 'tree_miss' in r:
            print('tree miss', r['tree_miss'])
        if 'table' in r:
            print('table', r['table'], r['landings'])
    if not (len({r['body_sha256'] for r in rows}) == len(rows) == 5):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='probe', windows_total=len(rows), unique_bodies=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', pool)]:
        p = HERE/name
        if '--write' in sys.argv:
            p.write_bytes(data)
        if not (p.read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
