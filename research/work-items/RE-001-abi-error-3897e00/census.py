"""RE-001 #3914. Rebuild the ABI error reached by the L1 action-9 decoder."""
import argparse
import json
import struct
import importlib.util
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location('frames', ROOT/'research/work-items/RE-001-abi-frames-38d3880/verify.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)
m, trees, require = frames.m, frames.trees, frames.require
digest, compare = frames.digest, frames.compare
WINDOW_PREFIX = 'node115-i3914-alloy-error-'
START, SIZE = 0x3897e00, 1182
CALLER = 0x38d3490
DIRECT = {0x4592620: 'const_hex12encode_inner', 0x43bd910: 'reserve21do_reserve_and_handle',
          0x38fa050: 'drop_in_place$LT$alloy_sol_types..abi..encoder..Encoder'}
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df498: (0x141e264, 'raw_vec12handle_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df8e0: (0x14502d0, '8grow_one'),
    0x64e61f0: (0x5bc3d60, '8grow_one'),
    0x64df520: (0x1681da0, 'panic_const_add_overflow'),
    0x64df870: (0x1681dc0, 'panic_const_mul_overflow'),
    0x64df770: (0x1680bd0, 'expect_failed'),
}
IMPORTS = {0x64df508: 'memcpy', 0x64df750: 'memset'}
DATA = {0x79f248: b'(address,string)', 0x79ebd7: b'no current suffix offset'}
LOCATIONS = {
    0x646e248: ('utils.rs', 28, 5), 0x646e230: ('abi/encoder.rs', 104, 13),
    0x646e260: ('abi/encoder.rs', 85, 44), 0x646e218: ('abi/encoder.rs', 104, 22),
}


def location(image, addr, suffix, line, col):
    require(type(addr) is int and isinstance(suffix, str) and suffix
            and type(line) is int and type(col) is int, 'panic location')
    length, ln, column = struct.unpack('<QII', image.read(addr+8, 16))
    require(0 < length <= 8192, 'panic location')
    path = image.read(image.relative[addr], length)
    require(path.endswith(('/src/'+suffix).encode()) and (ln, column) == (line, col), 'panic location')
    return dict(path_length=length, path_digest=digest(path), filename=suffix, line=ln, column=column)


def entry(image, size):
    table = image.elf.get_section_by_name('.symtab')
    require(type(size) is int and size > 0, 'extent')
    symbols = [s for s in table.iter_symbols() if s['st_info']['type'] == 'STT_FUNC']
    funcs = {s['st_value']: s for s in symbols}
    require(len(funcs) == len(symbols), 'duplicate function value')
    caller, = [v for v, f in funcs.items() if '9d_38d349017' in f.name]
    start, = [v for v, f in funcs.items() if '13invalid_tuple17' in f.name]
    for v, length in ((caller, 1007), (start, size)):
        require(funcs[v]['st_size'] == length and any(f['start'] == v and f['end'] == v+length
                for f in image.fdes), 'extent')
    body = image.read(caller, 1007)
    call, = [caller+i-1 for i, dest, op in m.references(body, caller) if dest == start and op == 'call']
    return table, funcs, start, dict(start=caller, call_site=call, callee=start, body=body.hex())


def run(n, folder):
    ctl = m.Image(folder/'control')
    _, _, old, control = entry(ctl, 1194)
    control['error_hex'] = ctl.read(old, 1194).hex()
    l = m.Image(folder/'probe')
    syms, funcs, y, caller = entry(l, SIZE)
    pers, = [v for v, f in funcs.items() if f.name == 'rust_eh_personality']
    rels = sorted(l.elf.get_section_by_name('.rela.text').iter_relocations(), key=lambda z:z['r_offset'])
    tf, t = trees.unwind(n, START, SIZE, 69, 0x5cad7b0)
    sf, s = trees.unwind(l, y, SIZE, 69, pers)
    require(frames.same(t, s), 'CFA or LSDA')
    a, b = n.read(START, SIZE), l.read(y, SIZE)
    fields, helpers = [], {}
    inventory = [z for z in rels if y <= z['r_offset'] < y+SIZE]
    for (i, u, op), (j, v, verb), z in zip(m.references(a, START), m.references(b, y), inventory, strict=True):
        require(i == j == z['r_offset']-y and op == verb, 'instruction')
        kind, add = z['r_info_type'], z['r_addend']
        sym = syms.get_symbol(z['r_info_sym'])
        field = dict(offset=i, width=4, kind=kind, addend=add, symbol=sym.name,
                     base=sym['st_value'], target=u, linked=v)
        if u in GOT:
            addr, tag = GOT[u]
            require(op == 'call' and kind == 9 and add == -4 and tag in sym.name and n.relative[u] == addr
                    and l.relative[v] == sym['st_value'], 'GOT')
            field['target_value'] = addr
            require(helpers.setdefault(addr, l.relative[v]) == l.relative[v], 'GOT split')
        elif u in IMPORTS:
            name = IMPORTS[u]
            require(op == 'call' and kind == 9 and add == -4 and sym.name.split('@')[0] == name, 'import')
            for image, slot in ((n, u), (l, v)):
                trees.filt.imported(image, slot, name)
        elif u == m.PLT:
            require(op == 'call' and kind == 4 and add == -4 and sym.name == '_Unwind_Resume', 'PLT')
            m.primary.resume(n, u)
            m.primary.resume(l, v)
        else:
            require(v == sym['st_value'] + add + 4, 'link')
            if u in DATA:
                data = DATA[u]
                require(op == 'lea' and kind == 2 and l.read(v, len(data)) == n.read(u, len(data)) == data, 'literal')
                field['data'] = data.hex()
            elif u in LOCATIONS:
                require(op == 'lea' and kind == 2, 'location')
                field['locations'] = [location(image, va, *LOCATIONS[u]) for image, va in ((n,u), (l,v))]
            else:
                require(kind == 4 and op == 'call' and DIRECT[u] in funcs[v].name, 'direct edge')
                helpers[u] = v
        fields.append(field)
    require({f['target'] for f in fields} == set(GOT)|set(IMPORTS)|set(DATA)|set(LOCATIONS)|set(DIRECT)|{m.PLT},
            'field coverage')
    require(len(set(helpers.values())) == len(helpers), 'fold')
    for addr, child, scale, args in [
        (0x14502d0, 0x1450330, '49c1e605', '41b80100000041b920000000'),
        (0x5bc3d60, 0x5bc3dc0, '4c8d34cd00000000', '41b80800000041b908000000'),
    ]:
        require(m.dest(n.read(addr,88), addr, 42) == child
                and bytes.fromhex(scale) in n.read(child,18) and l.read(helpers[addr]+38,12).hex() == args, 'stride')
    result = compare(b, a, fields)
    require(result['relocation_qualified'], 'text')
    for j in range(len(fields)):
        require(not compare(b, a, fields[:j]+fields[j+1:])['relocation_qualified'], 'omission')
    row = dict(start=START, end=START+SIZE, linked=y, symbol=funcs[y].name, source_offset=0,
               target_hash=digest(a), source_body_sha256=digest(b), compiled_hex=b.hex(),
               target_frame=tf, source_frame=sf, comparison=result, relocations=fields,
               rejected=trees.controls(a, b, START, y, fields))
    return dict(records=[row], helpers=frames.helper_rows(n, l, funcs, rels, helpers), target_sha256=trees.SHA,
                text_sha256=digest(l.elf.get_section_by_name('.text').data()), caller=caller, control=control)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE and len(row['relocations']) == 33 and
            row['comparison']['relocation_qualified'] is True and row['source_body_sha256'] == bodies_sha
            and all(isinstance(h, str) and len(h) == 64 and all(c in '0123456789abcdef' for c in h)
                    for h in (bodies_sha, census_sha)), 'error')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base+'/bodies.bin', base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'3897e00', component='foundation', dependency='vendored-crates',
                  target='node115', label='Alloy tuple type-check failure for (address,string) (0x3897e00)',
                  start=START, end=START+SIZE, target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='alloy-sol-types 1.6.1, rustc 1.95.0 ThinLTO',
                  boundary_basis='Complete node and rebuilt FDEs, STT_FUNC and 33 checked .rela.text fields',
                  evidence=evidence, relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha,evidence:census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    n = m.Image(frames.abi.TARGET)
    n.index = {f["start"]: f for f in n.fdes}
    require(digest(n.data) == trees.SHA, 'target')
    require(any(f['start'] == CALLER and f['end'] == CALLER+999 for f in n.fdes), 'caller FDE')
    site, = [CALLER+i-1 for i, u, op in m.references(n.read(CALLER, 999), CALLER) if op == 'call' and u == START]
    require(site == 0x38d3688, 'action 9')
    doc = run(n, args.build/'a')
    require(doc == run(n, args.build/'b'), 'repeat')
    body = bytes.fromhex(doc['records'][0]['compiled_hex'])
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, 'replay')
    print('node115', trees.SHA, 'two links', doc['text_sha256'])
    print('caller', hex(site), '999 bytes vs 1007; error control 1194')
    for x, h in doc["helpers"].items():
        print(hex(x), h["target_length"], h["source_length"], h.get("differences", "extent"))
    for row in doc['records']:
        q = row['comparison']
        print(hex(row['start']), hex(row['linked']), q['bytes'], q['raw_equal_bytes'], q['non_relocation_bytes'],
              len(row['relocations']), row['rejected'])


if __name__ == '__main__':
    main()
