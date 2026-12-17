"""RE-012. Verify both task vtables, state machines and release paths on node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-012-node115-tcp-reports'
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable

bind = runpy.run_path(str(HERE.parent/'RE-012-node115-listen-bind/proof.py'))['bind']
A, B, ABORT, UNWIND = 0x64dfdc8, 0x64dfdb8, 0x64df4c0, 0x63f0a50
# vtable, task drop, poll, delay drop, wait drop, Sleep drop, timer drop, writer drop
TRAFFIC = (0x6497428, 0x4780b20, 0x4781880, 0x4780f80, 0x4781000, 0x4780ca0, 0x4780ef0, 0x4780d00)
LZ4 = (0x6497698, 0x4783670, 0x4784e90, 0x4783e20, 0x4783ea0, 0x4783910, 0x4783cf0, 0x4783970)
DISPATCH = {
    0x7e1b00: (0x47818d6, 0x478195e, 0x478194c, 0x47818ff),
    0x7e1b10: (0x4781924, 0x4781982, 0x4781970, 0x4781bde),
    0x7e1c08: (0x4784ee5, 0x4784f6d, 0x4784f5b, 0x4784f0e),
    0x7e1c18: (0x4784f33, 0x4784f91, 0x4784f7f, 0x47851f1),
}


def native(im):
    before = json.loads((PRIOR/'records.json').read_text())
    observed = runpy.run_path(str(PRIOR/'replay.py'))['native'](im)
    require(before['target_sha256'] == SHA256 and
            json.loads(json.dumps(observed)) == before['native'], 'reporter trace')
    info = dict(reports=sha((PRIOR/'records.json').read_bytes()), calls=[], spans=[], dispatch=[])
    for pc, table in [(0x47818c6, 0x7e1b00), (0x4781914, 0x7e1b10),
                      (0x4784ed5, 0x7e1c08), (0x4784f23, 0x7e1c18)]:
        ins = im.read(pc, 16)
        require(ins[:3].hex() == '488d0d' and displacement(pc, ins, 3) == table
                and ins[7:].hex() == '486304814801c8ffe0', 'dispatch')
        data = im.read(table, 16)
        destinations = tuple(table+d for d in struct.unpack('<4i', data))
        require(destinations == DISPATCH[table] and
                all(im.fde(a) == im.fde(pc) for a in destinations), 'states in poll')
        for i in range(0, 16, 4):
            bad = bytearray(data)
            bad[i] ^= 1
            require(tuple(table+d for d in struct.unpack('<4i', bad)) != destinations, 'table mutation')
        info['dispatch'].append(dict(pc=pc, instruction=ins.hex(), address=table, data=data.hex(),
                                     destinations=destinations))
    for index, (vt, drop, poll, delay, wait, sleep, timer, writer) in enumerate((TRAFFIC, LZ4)):
        require(im.relative()[vt] == drop and im.relative()[vt+24] == poll and
                im.read(vt+8, 16) == struct.pack('<QQ', 336, 8), 'native vtable')
        sites = [(0x47819a6, 0x4781e92, 0x4781eef, 0x4781ebc, 0x4781c32),
                 (0x4784fb3, 0x4785547, 0x478559a, 0x4785569, 0x4785244)][index]
        for pc, target in zip(sites, [delay, sleep, wait, writer, timer], strict=True):
            ins = im.read(pc, 5)
            require(im.fde(pc)[0] == poll and ins[0] == 0xe8 and
                    displacement(pc, ins, 1) == target, 'native cleanup')
            info['calls'].append(dict(pc=pc, data=ins.hex(), source=poll, target=im.exact_fde(target)))
        suspended = b''.join(b'\xc6\x83'+struct.pack('<I', offset)+b'\x03'
                             for offset in (0x138, 0x140, 0x148))
        for pc, data in [
            ((0x47809cd, 0x47833e9)[index], b'\xbf\x50\x01\x00\x00'),
            ((0x4781899, 0x4784ea8)[index], bytes.fromhex('0fb68748010000')),
            ((0x4781d17, 0x47853e8)[index], bytes.fromhex('4c8dbbb0000000488dab40010000')),
            ((0x4781d47, 0x4785418)[index], suspended),
        ]:
            require(im.read(pc, len(data)) == data, f'task state {pc:#x}')
            info['spans'].append(dict(pc=pc, data=data.hex()))
    return info


def vtables(u):
    tables = {}
    for obj in u.group:
        for sec, data in obj.data.items():
            if not sec.startswith('.data.rel.ro') or len(data) != 32:
                continue
            reloc = list(obj.rela(sec))
            if not any('asynchronous4logs' in sym[0] for _, _, _, sym in reloc):
                continue
            require([(o, k, a) for o, k, a, _ in reloc] == [(0, 1, 0), (24, 1, 0)], 'task pointers')
            require(data[8:24] == struct.pack('<QQ', 336, 8), 'source future layout')
            drop, poll = [u.func(obj, sym) for _, _, _, sym in reloc]
            require('drop_in_place' in drop[1], 'destructor')
            target, = (t for t, name in [(TRAFFIC, '14traffic_logger28'), (LZ4, '9lz4_stats28')]
                       if name in poll[1])
            require(target not in tables, 'one vtable per task')
            tables[target] = drop, poll
    require(len(tables) == 2, 'task vtables')
    return tables


def paths(u):
    tables = vtables(u)
    funcs, refs, sources = {}, {}, []
    for i, addresses in enumerate((TRAFFIC, LZ4)):
        vt, d, p, outer, wait, sleep, timer, writer = addresses
        drop, poll = tables[addresses]
        delay = u.child(poll, (83, 87)[i], '13sleep_seconds28')
        timer_drop = u.child(drop, 105, 'tokio..runtime..Timer')
        writer_drop = u.child(drop, 120, 'daily_liner..DailyLiner')
        require(u.child(poll, (461, 528)[i], 'daily_liner..DailyLiner') == writer_drop, 'writer')
        require(u.child(poll, (169, 173)[i], 'tokio..runtime..Timer') == timer_drop, 'timer')
        funcs.update({d: (u, drop), p: (u, poll), timer: (u, timer_drop), writer: (u, writer_drop),
                      outer: (u, u.child(poll, (60, 62)[i], 'listener..sleep_seconds')),
                      sleep: (u, u.child(delay, 904, 'tokio..time..sleep..Sleep')),
                      wait: (u, u.child(delay, 928, 'listener..wait'))})
        refs[d] = [A, B, timer, writer, timer, ABORT, writer, UNWIND, ABORT]
        for pc in (outer, sleep, wait):
            refs[pc] = [A, B, timer, timer, UNWIND, ABORT]
        writes = [u.child(poll, off, 'DailyLiner10write_with') for off in ((266,), (286, 354))[i]]
        require(len(set(f[1] for f in writes)) == len(writes), 'writer monomorphizations')
        sampling = u.child(poll, (180, 184)[i], ('sample_traffic', 'sample_compression')[i])
        sources.append(dict(vtable=vt, size=336, alignment=8, drop=stable(drop[1]),
                            poll=stable(poll[1]), delay=stable(delay[1]), delay_body=delay[3].hex(),
                            sampling=stable(sampling[1]), writers=[stable(f[1]) for f in writes]))
    return funcs, refs, sources


def check(im, group, pc, entry, refs):
    _, fn = group[pc]
    body = bytes.fromhex(entry['target'])
    require(entry['comparison']['relocation_qualified'], f'unmasked bytes {pc:#x}')
    entry['bindings'] = []
    mask = set()
    for rel, dest in zip(fn[0].rela(fn[2]), refs[pc], strict=True):
        entry['bindings'].append(bind(im, group, pc, body, rel, dest))
        off = rel[0]
        mask.update(range(off, off+4))
        bad = bytearray(body)
        bad[off] ^= 1
        require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mask')
        try:
            bind(im, group, pc, bad, rel, dest)
        except ValueError:
            continue
        raise ValueError('masked redirect accepted')
    for i in set(range(len(body))) - mask:
        bad = bytearray(body)
        bad[i] ^= 1
        require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mutation')
    return len(body)-len(mask), len(entry['bindings'])


def run(directory):
    im = image()
    info = dict(target_sha256=SHA256, native=native(im), records=[], supporting=[])
    group, refs, info['tasks'] = paths(Units(directory, 'tcp-reports'))
    pos, unmasked, redirects, raw = 0, 0, 0, []
    for pc, (u, fn) in group.items():
        entry = row(im, u, pc, fn, pos)
        if pc in refs:
            n, m = check(im, group, pc, entry, refs)
            unmasked += n
            redirects += m
        else:
            require(entry['comparison'] is None, 'recheck extent')
        key = 'records' if pc in refs else 'supporting'
        info[key].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    info['controls'] = dict(unmasked=unmasked, redirects=redirects)
    return info, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / name).write_text(data)
        else:
            require((HERE / name).read_text() == data, name+' changed')
    print(SHA256, report['controls'], len(report['native']['calls']), 'calls')
    for key in ('records', 'supporting'):
        for r in report[key]:
            c = r['comparison']
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   c['non_relocation_difference_offsets']) if c else 'extent mismatch')

