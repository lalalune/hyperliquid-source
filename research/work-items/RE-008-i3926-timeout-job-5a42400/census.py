"""RE-008 #3926. Timeout ring job result cleanup on Linux x86-64 node #115."""
import argparse
from io import BytesIO
from elftools.elf.elffile import ELFFile
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent
previous = runpy.run_path('research/work-items/RE-008-i3926-validator-create-595e810/census.py')
uw, base, require, compare, digest, symbol = (previous[k] for k in
    ('uw', 'base', 'require', 'compare', 'digest', 'symbol'))
functions = previous['prior']['functions']
WINDOW_PREFIX = 'node115-re008-timeout-job-'
JOIN, WORKER = 0x59defb0, 0x5663bf0
TASK, ERROR = 0x5a42400, 0x5a4da30
FREE, RESUME = 0x64df4a0, 0x63f0a50
FIELDS = [(140, FREE), (172, FREE), (203, FREE), (254, FREE), (262, RESUME)]
RULES = {
    TASK: ('Task', 266, FIELDS),
    0x56277c0: ('Task', 266, FIELDS),
    0x5a3c610: ('Inline', 266, FIELDS),
    0x5621b30: ('Inline', 266, FIELDS),
    0x5a59330: ('Drain', 288, [(off+22, dst) for off, dst in FIELDS]),
    0x5641640: ('Drain', 288, [(off+22, dst) for off, dst in FIELDS]),
    ERROR: ('QcError', 101, [(57, FREE), (89, FREE)]),
    0x56365d0: ('QcError', 101, [(57, FREE), (89, FREE)]),
}
# Join, pending initialization, queued worker LEA, error drop, job drop, stack slot.
CALLS = {
    TASK: (JOIN, 0x59df023, 0x59df0ad, 0x59df531, 0x59df540, 80),
    0x56277c0: (0x544b280, 0x544b2fc, 0x544b386, 0x544b81c, 0x544b82e, 240),
    0x5a3c610: (0x59e4d50, 0x59e4dcf, 0x59e4e59, 0x59e5287, 0x59e5295, 80),
    0x5621b30: (0x54517c0, 0x545183f, 0x54518c9, 0x5451d39, 0x5451d48, 80),
    0x5a59330: (0x59e6a90, 0x59e6b0f, 0x59e6b99, 0x59e6fc7, 0x59e6fd5, 80),
    0x5641640: (0x54532c0, 0x545333f, 0x54533c9, 0x545380a, 0x5453818, 80),
}
# Worker, result offset, load, bridge call and bridge.
WORKERS = {
    'Task': (WORKER, 56, 0x5663cf6, 0x5663ca2, 0x5b37b70),
    'Inline': (0x5664ce0, 80, 0x5664de8, 0x5664d80, 0x5b37b70),
    'Drain': (0x5660fb0, 72, 0x566106c, 0x5661027, 0x5b3bd10),
}


def joins(im, decoder):
    for va, (fn, init, lea, error, site, slot) in CALLS.items():
        worker, offset, load, call, bridge = WORKERS[RULES[va][0]]
        qc = ERROR if fn in (JOIN, 0x59e4d50, 0x59e6a90) else 0x56365d0
        panic = {WORKER: 0x5663f35, 0x5664ce0: 0x5665051, 0x5660fb0: 0x56612c5}[worker]
        require(im.at(panic, 4).hex() == '40b531e9' and
                im.operand(worker, panic+4-worker) == load, panic)
        for start, sites in [(fn, [init, lea, error, site]), (worker, [call, load, panic, panic+3])]:
            body = im.body(start)
            code = {i.address: i for i in decoder.disasm(body, start)}
            require(sum(i.size for i in code.values()) == len(body), start)
            print('context', hex(start), hex(start+len(body)), digest(body))
            for address in sites:
                i = code[address]
                print(hex(address), i.bytes.hex(), i.mnemonic, i.op_str)
        require(im.at(init, 8) == b'\xc6\x84\x24'+struct.pack('<I', slot+offset)+b'\x2f', init)
        arg = bytes.fromhex('488d7c2450' if slot == 80 else '488dbc24f0000000')
        require(im.at(site-len(arg), len(arg)) == arg, site)
        require(im.operand(fn, lea+3-fn) == worker, lea)
        require(im.at(load, 4) == bytes([15, 182, 67, offset]), load)
        for start, at, dest in [(fn, site, va), (fn, error, qc), (worker, call, bridge)]:
            require(im.at(at, 1) == b'\xe8' and im.operand(start, at+1-start) == dest, at)


def context(im, node):
    print('Linux x86-64 #115', base['SHA'])
    base['check_resume'](node, RESUME)
    require(node.slots[FREE] == '0x635de30', 'deallocation')
    print('RELATIVE', hex(FREE), node.slots[FREE])
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    joins(im, decoder)
    for va, size, sites in [
        (JOIN, 1472, [0x59df008, 0x59df023, 0x59df0ad, 0x59df0b8, 0x59df2e7,
                      0x59df301, 0x59df31c, 0x59df325, 0x59df525, 0x59df531, 0x59df53b, 0x59df540]),
        (WORKER, 864, [0x5663cf6, 0x5663cfd, 0x5663d1b, 0x5663da8, 0x5663e1d]),
        (TASK, 266, [0x5a42405, 0x5a4240c, 0x5a4242a, 0x5a42433, 0x5a4243d, 0x5a42442,
                     0x5a4244c, 0x5a42450, 0x5a42454, 0x5a4245f, 0x5a42461, 0x5a4246a,
                     0x5a42490, 0x5a42494, 0x5a424b3, 0x5a424d5, 0x5a42505])]:
        data = im.body(va)
        require(len(data) == size == node.frame(va)['range'], va)
        decoded = {i.address: i for i in decoder.disasm(data, va)}
        require(sum(i.size for i in decoded.values()) == size, va)
        print('FDE', hex(va), hex(va+size), digest(data))
        for site in sites:
            inst = decoded[site]
            print(hex(site), inst.bytes.hex(), inst.mnemonic, inst.op_str)
    for addr, expected in [(0x59df023, 'c68424880000002f'), (0x59df0b8, '488d5c2450'),
                           (0x59df53b, '488d7c2450'), (0x5663cf6, '0fb64338'),
                           (0x5663e1d, '48878388000000')]:
        require(im.at(addr, len(expected)//2).hex() == expected, addr)
    for site, dest in ((0x59df531, ERROR), (0x59df540, TASK)):
        require(im.at(site, 1) == b'\xe8' and im.operand(JOIN, site+1-JOIN) == dest, site)
    require(im.operand(JOIN, 0x59df0b0-JOIN) == WORKER, 'worker')
    require(im.operand(JOIN, 0x59df327-JOIN) == 0x64e6ca0 and
            node.slots[0x64e6ca0] == '0x5bbebc0', 'panic path')


def pick(funcs, ty):
    name, = [n for n in funcs if 'drop_in_place$LT$node..'+ty+'$GT$' in n]
    return name, *funcs[name]


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    context(im, node)
    states = ELFFile(BytesIO((path/'states.o').read_bytes()))
    for name, tag in [('waiting', 47), ('success', 46), ('panicked', 49)]:
        raw = states.get_section_by_name('.text.'+name).data()
        prefix = '4889f8' + ('4889770848895710' if name == 'panicked' else '')
        require(raw == bytes.fromhex(prefix+'c607')+bytes([tag, 195]), name)
        print('constructor', name, raw.hex(), 'tag', hex(tag))
    funcs = functions(path/'job')
    linked = uw.Image((path/'job/node').read_bytes())
    tag, default = functions(path/'tag'), functions(path/'default')
    records, pool, offsets = [], b'', {}
    for va, (ty, size, edges) in RULES.items():
        name, obj, sec, n = pick(funcs, ty)
        raw, target = obj.section(sec), im.body(va)
        start = linked.symbols[name]
        frame = node.frame(va)
        require(len(raw) == size == len(target) == n == frame['range'], ty)
        status = [uw.cause(f, frame) for f in (obj.frame(sec, 0), linked.frame(start))]
        print('object', name, digest(raw), 'target', digest(target))
        print('unwind', status, digest(frame['cie']), frame['cfa'].hex(), frame['lsda'], frame['sites'])
        require(status == ['equal', 'equal'], status)
        if ty != 'QcError':
            add = size-266
            require(frame['sites'] == [(92+add, 5, 213+add, 0), (97+add, 169, 0, 0)], 'landing pad')
        fields, placed, masks = [], bytearray(raw), set()
        for (off, (kind, idx, add)), (at, dest) in zip(sorted(obj.relocations(sec).items()), edges, strict=True):
            ref = symbol(obj, idx)
            require((off, kind, add, ref) == (at, 9 if dest == FREE else 4, -4,
                    '_rjem_sdallocx' if dest == FREE else '_Unwind_Resume'), ref)
            require(raw[off:off+4] == bytes(4) and im.operand(va, off) == dest, off)
            print('field', hex(off), kind, add, ref, hex(dest))
            struct.pack_into('<i', placed, off, dest-va-off-4)
            fields.append(dict(offset=off, width=4, kind=kind, addend=add))
            masks.update(range(off, off+4))
        result = compare(raw, target, fields)
        print('comparison', result)
        require(placed == target and result['relocation_qualified'] and
                compare(linked.body(start, n), target, fields)['relocation_qualified'], name)
        if ty == 'Inline':
            sibling = pool[offsets['Task']:offsets['Task']+size]
            delta = [i for i in range(size) if sibling[i] != raw[i]]
            require(delta == [8, 79, 83, 147, 161, 183, 193], 'capture offsets')
            require(not compare(sibling, target, fields)['relocation_qualified'], 'swap')
            print('rejected outer job in place of inline job', delta)
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            require(compare(raw, bad, fields)['relocation_qualified'] == (i in masks) and placed != bad, i)
        for bad in (raw[:-1], raw+b'\0'):
            try:
                compare(bad, target, fields)
            except ValueError:
                continue
            raise ValueError('extent')
        print('rejected', size, 'single bit flips and both extent changes')
        _, other, section, length = pick(tag, ty)
        changed = other.section(section)
        diff = [(i, a, b) for i, (a, b) in enumerate(zip(raw, changed, strict=True)) if a != b]
        print('tag control', ty, length, digest(changed), diff)
        require(length == size and diff == [(24 if ty == 'QcError' else 68+size-266, 19, 18)], ty)
        require(not compare(changed, target, fields)['relocation_qualified'], ty)
        _, other, section, length = pick(default, ty)
        print('default cold inlining', ty, length, digest(other.section(section)))
        require(length == (size if ty == 'QcError' else size-31), ty)
        if ty not in offsets:
            offsets[ty] = len(pool)
            pool += raw
        source_offset = offsets[ty]
        require(pool[source_offset:source_offset+size] == raw, 'twin')
        records.append(dict(start=va, end=va+size, source_offset=source_offset, symbol=name,
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            comparison=result, relocations=fields, destinations=[d for _, d in edges],
                            unwind=status, sites=frame['sites']))
    return pool, dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    windows = []
    labels = {'Task': 'outer ring', 'Inline': 'inline span', 'Drain': 'pointer pair'}
    for i, row in enumerate(records):
        va = row['start']
        ty, n, _ = RULES[va]
        require(row['end'] == va+n and row['comparison']['relocation_qualified'], ty)
        if va not in CALLS:
            continue
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), component='consensus', target='node115',
            label=f'Timeout {labels[ty]} verification job cleanup ({va:#x})', start=va, end=va+n,
            target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
            source=dict(path=body, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
            relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    require([w['start'] for w in windows] == list(CALLS), 'windows')
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
