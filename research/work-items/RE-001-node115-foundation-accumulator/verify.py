"""Replay node #115's hourly accumulator constructor, lazy entry and caller."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-occurrences/verify.py'))
removal = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-map-removal/verify.py'))
check_code = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-map-timestamps/verify.py'))['check_code']
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read, target = base['read'], base['target']
METHODS = {
    0x1545d20: (16, 'measured', '11with_stream', 'Accumulator constructor', None),
    0x4da4020: (1, 'observer', '14or_insert_with', 'Entry::or_insert_with accumulator', None),
    0x51f1850: (16, 'observer', '12insert_entry', 'tree insertion', 'rust-alloc'),
    0x57ef980: (16, 'observer', '10insert_mut', 'ring insertion', 'rust-alloc'),
    0x4dc29d0: (16, 'observer', '5entry17h', 'metric lookup', None),
    0x57e7100: (1, 'observer', '7observe17h', 'consensus caller', None),
    0x582ad40: (1, 'metric', 'Display', 'metric name', None),
    0x15ebba0: (16, 'measured', 'Display', 'stream name formatting', 'rust-core'),
}
GOT = {
    0x64df498: ('12handle_error', 0x141e264), 0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df6e8: ('12format_inner', 0x141e3a0), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64e0f98: ('7streams5start', 0x1546700), 0x64e0fa0: ('7streams6hourly', 0x1546000),
    0x64e0f90: ('8measured4init', 0x1545d20), 0x64e0f68: ('8measured6sample', 0x1545900),
    0x64df720: ('9Formatter3pad', 0x167fa70), 0x64df770: ('13expect_failed', 0x1680bd0),
    0x64ebce8: ('Metric', 0x582ad40),
}
LITERALS = {
    0x432ed3: b'\x0aconsensus/\xc0\0', 0x44e48f: b'\x14accumulator_buckets/\xc0\0',
    0x9171a2: b'Out of bounds access', 0x9365e7: b'CommittedBlocks', 0x9365f6: b'CommittedTxs',
    0x452150: b'CommittedTxBytes', 0x936602: b'DroppedTxs', 0x93660c: b'RpcRequestsRegistered',
    0x936621: b'RpcRequestsSent', 0x936630: b'RoundQc', 0x936637: b'RoundTc', 0x93663e: b'RoundCatchUp',
}
CONTEXT = {
    0x57e1f80: [(0x57e1f8b, 0x57e2027), (0x57e2094, 0x57e20d4)],
    0x1545900: [(0x154591c, 0x1545987), (0x154598f, 0x15459ad), (0x1545aaf, 0x1545b53),
                (0x1545c50, 0x1545c8d), (0x1545cb6, 0x1545cc3)],
    0x14c3670: [(0x14c3684, 0x14c3698), (0x14c36be, 0x14c36d3), (0x14c3755, 0x14c3772)],
    0x1545eb0: [(0x1545ed0, 0x1545f58), (0x1545f74, 0x1545f88)],
    0x159ca40: [(0x159cb00, 0x159cb05)],
    0x1598e80: [(0x1598ea9, 0x1598ead), (0x1598ed5, 0x1598efd), (0x1598f11, 0x1598f15)],
    0x15608d0: [(0x15608e3, 0x1560921)],
}
SITES = {
    0x57e1f8d: "483b4748", 0x57e1f9a: "e8b119cefb", 0x57e201a: "4c8d7318",
    0x1545941: '4d0f41ee', 0x154595a: '4c0f45e0', 0x1545981: '0f847d010000',
    0x1545af1: '7211', 0x1545b04: '4489bbe0000000', 0x1545c5b: 'e810daf7ff',
    0x1545cc0: '0f1103', 0x14c36c1: 'e8ea270800', 0x14c375a: 'c604030a',
    0x459e8c: b'time'.hex(), 0x466d96: b'ndelta'.hex(), 0x15608f4: 'be54000000',
    0x4679d0: 'ded6ff7f7f510100ffc99a3b',
}


def context(im):
    for a, value in SITES.items():
        require(read(im, a, len(value)//2).hex() == value, f'anchor {a:#x}')
    for slot, dest in [(0x64e10a0, 0x1570bf0), (0x64e0990, 0x1629690), (0x64e0f70, 0x15ed960), (0x64e0f80, 0x1546570),
                       (0x64e1158, 0x1628bc0), (0x64e1160, 0x162a760)]:
        require(im.relative().get(slot) == dest, 'clock or calendar')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    traces = {}
    for parent, slices in CONTEXT.items():
        instructions = {i.address: i for i in md.disasm(target(im,parent),parent)}
        for start, end in slices:
            require(start in instructions and (end in instructions or end == im.exact_fde(parent)[1]),
                    f'slice {start:#x}')
            traces[hex(start)] = [f'{a:#x} {i.mnemonic} {i.op_str}'.rstrip()
                                  for a,i in instructions.items() if start <= a < end]
    return dict(capstone=capstone.__version__, traces=traces)


def data(im, dest, obj, sec, ptr, parent, symbol):
    raw = obj.data[sec][ptr:]
    if dest in LITERALS:
        literal = LITERALS[dest]
        require(raw.startswith(literal) and read(im, dest, len(literal)) == literal, f'literal {dest:#x} {raw[:32]} {literal}')
        return dict(literal=literal.hex())
    if dest == 0x935ca0:
        require(parent == 0x582ad40 and len(raw) == 36, 'metric jump table')
        slots = []
        for p,k,add,(_,text,val) in obj.operands(sec):
            jump = dest + struct.unpack('<i',read(im,dest+p,4))[0]
            require((p,k,text) == (len(slots)*4,2,'.text.'+symbol)
                    and parent+val+add-p == jump, 'metric arm')
            slots.append(jump)
        require(len(set(slots)) == 9, 'arm count')
        return dict(jumps=slots)
    require(dest == 0x649cc08 and im.location(dest, im.relative()) ==
            ('base/src/l1_map/entry.rs', 64, 17), 'target location')
    (pos,k,add,(_,sub,val)), = obj.operands(sec)
    _, size, line, col = struct.unpack('<QQII', raw)
    path = obj.data[sub][val+add:val+add+size]
    require((pos,k) == (0,1) and path.endswith(b'node115-base/src/l1_map.rs'), 'source path')
    source = (HERE.parents[2]/'src/node115-base/src/l1_map.rs').read_text()
    require(source.splitlines()[line-1][col-1:].startswith('expect("Out of bounds access")'), 'expect')
    return dict(location=im.location(dest, im.relative()), rebuilt=[line,col])


NESTED = {
    0x4c831d0: 'insert_recursing', 0x57fea20: 'grow', 0x5817bb0: 'wrap_copy', 0x5962a80: 'grow_one', 0x5963650: 'finish_grow',
    0x4c29bc0: 'drop_in_place', 0x57d7310: 'drop_in_place', 0x4c32970: 'drop_in_place',
    0x51c3e20: 'drop_in_place',
}
GOT.update({
    0x64df580: ("_rjem_rallocx",0x635a790), 0x64df588: ("_rjem_realloc",0x635a7a0),
    0x64df590: ("_rjem_mallocx",0x63577f0),
    0x64df490: ('handle_alloc_error', 0x141e251), 0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64df570: ('slice_index_fail', 0x16817e0), 0x64df6b8: ('panic_fmt', 0x1680e80),
    0x64df730: ('5panic', 0x1680e60), 0x64df830: ('unwrap_failed', 0x1680c10),
    0x64ebd88: ('4grow', 0x57fea20), 0x64ebe58: ('8grow_one', 0x5962a80),
})


EXPECTED_STREAMS_RS_EXACT = ['use node115_base::{daily_liner::DailyLiner, time};', '#[inline(never)]', 'pub fn start(name: &str) -> DailyLiner {', '    DailyLiner::open(".", name, time::utc_now, || 0)', '}', '#[inline(never)]', 'pub fn hourly(stream: DailyLiner) -> DailyLiner {', '    stream.into_hourly(&time::utc_now())', '}']

def streams_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_STREAMS_RS_EXACT else 'streams.rs'

EXPECTED_AGG_LIB_RS_EXACT = ['pub use node115_base::{daily_liner, time};', '#[path = "accumulator.rs"]', 'pub mod accumulator;', '#[path = "cadence.rs"]', 'pub mod cadence;', 'pub use accumulator::Accumulator;', '#[inline(never)]', 'pub fn init(name: &str) -> Accumulator {', '    Accumulator::with_stream(name, |path| streams::hourly(streams::start(path)))', '}', '#[inline(never)]', 'pub fn sample(acc: &mut Accumulator, delta: i64) {', '    acc.record(delta)', '}']

def agg_lib_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_AGG_LIB_RS_EXACT else 'agg-lib.rs'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if streams_rs_exact_mismatch(open(_exact_dir / 'streams.rs').read().splitlines()):
        raise AssertionError('streams.rs exact mismatch')
    if agg_lib_rs_exact_mismatch(open(_exact_dir / 'agg-lib.rs').read().splitlines()):
        raise AssertionError('agg-lib.rs exact mismatch')
    ctx = context(im)
    imports = removal['imports'](im)
    builds = {i: base['inputs'](directory/str(i)) for i in (1,16)}
    selected = {}
    for a,(units,unit,part,_,_) in METHODS.items():
        linked = target(im,a)
        found = []
        for name,(owner,obj,sec) in builds[units][0].items():
            if owner == unit and part in name:
                body, fields = obj.functions[name]
                if len(body) == len(linked) and compare(body,linked,fields)['relocation_qualified']:
                    found.append(name)
        require(len(found) == 1, f'method {a:#x} {found}')
        selected[a] = found[0]
    pending = list(METHODS)
    rebuilt, rows = bytearray(), {}
    while pending:
        a = pending.pop(0)
        if a in METHODS:
            units, _, _, method, dep = METHODS[a]
        else:
            units, method = 16, NESTED[a]
            dep = 'rust-core' if method == 'drop_in_place' else 'rust-alloc'
        name = selected[a]
        functions, symbols = builds[units]
        _, obj, section = functions[name]
        body, fields = obj.functions[name]
        linked = target(im,a)
        metrics = compare(body,linked,fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        bindings = []
        for p,k,add,(label,sec,ptr) in obj.operands(section):
            dest = a+p+4+struct.unpack_from('<i',linked,p)[0]
            require(add == -4, 'relative displacement')
            item = dict(offset=p,kind=k,destination=dest,addend=add)
            edge = None
            if k == 9:
                if dest in imports:
                    require(label == imports[dest], 'import')
                else:
                    marker, edge = GOT[dest]
                    require(marker in label and im.relative()[dest] == edge, 'GOT')
                    item['resolved'] = edge
            elif k == 4 or (k == 2 and dest == 0x15ebba0):
                if label == '_Unwind_Resume':
                    require(removal['bucket']['plt_import'](im,dest) == label, 'unwind')
                else:
                    edge = dest
                    im.exact_fde(edge)
            else:
                require(k == 2, 'data')
                build = obj
                if not sec:
                    build,sec,ptr = symbols[label]
                if dep == 'rust-alloc':
                    item.update(removal['data_binding'](im,build,sec,ptr,dest))
                else:
                    item.update(data(im,dest,build,sec,ptr,a,name))
            if edge is not None:
                child = label.removeprefix('.text.')
                if edge in NESTED:
                    require(NESTED[edge] in child and child in functions, 'nested method')
                    if edge not in selected:
                        selected[edge] = child
                        pending.append(edge)
                    require(selected[edge] == child, 'nested binding')
                elif edge in selected and edge != 0x1545d20:
                    require(child.split('.llvm.')[0] == selected[edge].split('.llvm.')[0],
                            f'method binding {edge:#x}')
                elif k == 4:
                    other = target(im,edge)
                    src, masks = functions[child][1].functions[child]
                    item.update(target_size=len(other), source_size=len(src),
                                target_hash=digest(other), source_hash=digest(src))
                    if len(src) == len(other):
                        item['comparison'] = compare(src,other,masks)
                    if a == 0x4dc29d0:
                        require(item.get('comparison',{}).get('relocation_qualified'), 'lookup helper')
                    else:
                        require('DailyLiner' in child and edge in (0x4c321d0,0x51c3960,0x57e1f80),
                                f'open release {a:#x} {edge:#x} {child}')
            if k != 2 or edge:
                item['symbol'] = label
            bindings.append(item)
        row = dict(start=a, end=a+len(body), method=method, dependency=dep, units=units,
                   symbol=name, source_offset=len(rebuilt), source_body_sha256=digest(body),
                   target_body_sha256=digest(linked), relocations=fields, comparison=metrics,
                   bindings=bindings)
        check_code(row,body,linked)
        rows[a] = row
        rebuilt.extend(body)
    require(set(rows) == set(METHODS) | set(NESTED), 'reachable functions')
    controls(im, list(rows.values()), rebuilt)
    caller = rows.pop(0x57e7100)
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(rebuilt)} bytes including caller.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked, caller=caller, context=ctx), rebuilt


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'anchor {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    for record in doc['records']:
        metrics = record['comparison']
        print(f"{record['start']:#x} {record['method']} {metrics['raw_equal_bytes']}/{metrics['bytes']} raw")
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
