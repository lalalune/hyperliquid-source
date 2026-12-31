"""RE-009 #3923. Rayon drain and uncommitted row cleanup."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
A = 0x5b20d20
ROW = 0x5b0b540
FIELDS = {
    0x6f: (9, 0x64df568, 'memmove'),
    0x7b: (2, 0x64bcb48, ''),
    0x81: (9, 0x64df520, 'panic_const_add_overflow'),
    0xac: (9, 0x64df568, 'memmove'),
    0xc0: (2, 0x64bb250, ''),
    0xc8: (9, 0x64df570, 'slice_index_fail'),
    0xcf: (2, 0x64bb268, ''),
    0xd8: (9, 0x64df570, 'slice_index_fail'),
}


def import_name(t, slot):
    def read(name):
        section, = [s for s in t.sections if s['name'] == name]
        return t.read(section['address'], section['size'])
    info, = [r for a,r,b in struct.iter_unpack('<QQq',read('.rela.dyn')) if a == slot and b == 0]
    require(info & 0xffffffff == 6, 'GLOB_DAT')
    offset = struct.unpack_from('<I',read('.dynsym'),(info >> 32)*24)[0]
    return read('.dynstr')[offset:].split(b'\0',1)[0].decode()


def measure(t, image, objects, functions, start, offset):
    is_row = start == ROW
    token = 'drop_in_place$LT$run..Row$GT$17' if is_row else 'drop_in_place$LT$rayon..vec..Drain$LT$'
    expected = {p: (9, 0x64df4a0, '_rjem_sdallocx') for p in (0x20, 0x72)} if is_row else FIELDS
    unit, = [u for s,u in functions.items() if token in s]
    code, fields = unit[2:]
    native = t.body(start)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(native) == len(code) == (128 if is_row else 220) and result['relocation_qualified'], result)
    decoded, linked, links = base.edges(t, start), bytearray(code), []
    require(set(decoded) == set(expected) == {f[0] for f in fields}, 'operands')
    for field in fields:
        pos, kind, add, ref, *_ = field
        inst, va = decoded[pos]
        reloc, dest, token = expected[pos]
        require(add == -4 and token in ref and kind == reloc and dest == va, ref)
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=base.parallel.stable(ref))
        if is_row:
            require(ref == token and inst.mnemonic == {0x20: 'mov', 0x72: 'jmp'}[pos], 'allocator')
            require(t.relative[va] == 0x635de30, 'sdallocx GOT')
            row['destination'] = hex(t.relative[va])
        elif va == 0x64df568:
            require(import_name(t, va) == ref == 'memmove', 'import')
        elif kind == 9:
            slot_target = 0x1681da0 if pos == 0x81 else 0x16817e0
            require(t.relative[va] == slot_target, 'GOT')
            row['destination'] = hex(slot_target)
        else:
            row.update(base.parallel.bind_constant(t, objects, unit, field, va))
            row['location'] = base.parallel.crate_path(row['location'])
        links.append(row)
        struct.pack_into('<i', linked, pos, va-start-pos+add)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(start)
    require(src['personality'] is None and dst['personality'] is None, 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src.get('lsda') == dst.get('lsda'), 'unwind')
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    swaps = [(0x20, 0x64df480), (0x72, 0x64df480)] if is_row else [(0xc0, 0x64bb268), (0x6f, 0x64df520)]
    for pos, wrong in swaps:
        corrupt = bytearray(native)
        struct.pack_into('<i', corrupt, pos, wrong-start-pos-4)
        require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    hits = [a for a, f in t.fdes.items() if f['end']-a == len(code) and
            prior.qualifies(code, t.body(a), fields)]
    require(hits == ([0x4c29b40, 0x57d7290, ROW] if is_row else [start]), hits)
    return code, dict(hits=hits, start=start, end=start+len(code), fde=t.fdes[start], symbol=base.parallel.stable(unit[1]),
                source_offset=offset, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links,
                source_frame=src, target_frame=dst, unwind=status)


def measure_pair(t, image, build):
    code, drain = measure(t, image, *build, A, 0)
    body, row = measure(t, image, *build, ROW, len(code))
    return code + body, [drain, row]


def cleanup_paths(t, image):
    routes = lists.routes(t)
    for _, _, _, driver, bridge in lists.PATHS:
        calls = []
        for start, offset, target in (
                (driver, 0xb9, A), (driver, 0x113, A),
                (bridge, 0x3e3, ROW), (bridge, 0x3f4, 0x5b0da90), (bridge, 0x3fc, 0x63f0a50)):
            ins, dest = lists.edges(t, start)[offset+1]
            require(ins.address == start+offset and dest == target and ins.mnemonic == 'call', 'route')
            calls.append(dict(address=hex(ins.address), dest=hex(dest), raw=ins.bytes.hex()))
        sites = image.frame(bridge)['sites']
        require((0x386, 0x19, 0x3d8, 0) in sites and (0xcd, 0x6a, 0x3d3, 0) in sites, 'pads')
        require((130, 50, 267, 0) in image.frame(driver)['sites'], 'driver pad')
        refs = lists.edges(t, bridge)
        require(refs[0x389][1] == 0x93e2cb and
                t.read(0x93e2cb, 34) == b'too many values pushed to consumer' and
                refs[0x39b][1] == 0x64df6b8 and t.relative[0x64df6b8] == 0x1680e80, 'panic')
        print(hex(driver), hex(bridge), [c['address'] for c in calls])
        routes.append(dict(driver=driver, bridge=bridge, sites=sites, calls=calls))
    return routes


def replay(t, tmp, deps):
    source = (HERE/'drain.rs').read_text()
    image = unwind.Image(t.data)
    routes = cleanup_paths(t, image)
    pair = measure_pair(t, image, lists.build(tmp/'first', deps, source, 4))
    require(pair == measure_pair(t, image, lists.build(tmp/'repeat', deps, source, 4)), 'repeat')
    code, rows = pair
    for row in rows:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/', r['bytes'],
              'outside', r['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind equal; mutations and swaps rejected')
    controls = []
    for name, before, after, addr, token in [
        ('short', '[u8; 20]', '[u8; 16]', A, 'drop_in_place$LT$rayon..vec..Drain$LT$'),
        ('wide', '[u8; 20]', '[u8; 24]', A, 'drop_in_place$LT$rayon..vec..Drain$LT$'),
        ('shift', '[u64; 4], Vec<u8>, [u64; 11]', '[u64; 5], Vec<u8>, [u64; 10]',
         ROW, 'drop_in_place$LT$run..Row$GT$17'),
    ]:
        variant = source.replace(before, after)
        if name == 'short':
            variant = variant.replace('== 136', '== 128')
        require(variant != source, name)
        _, fs = lists.build(tmp/name, deps, variant, 4)
        candidates = [u for s, u in fs.items() if token in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(addr), u[3]) for u in candidates), name)
        sizes = sorted(len(u[2]) for u in candidates)
        print('rejected', name, sizes)
        controls.append(dict(name=name, lengths=sizes))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=rows,
                      controls=controls, routes=routes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
