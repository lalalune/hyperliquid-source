"""RE-001 #3914. Packed ABI byte slice reached from the L1 action-9 decoder."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('frames', ROOT/'research/work-items/RE-001-abi-frames-38d3880/verify.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)
m, trees, require = frames.m, frames.trees, frames.require
digest, compare = frames.digest, frames.compare
WINDOW_PREFIX = 'node115-i3914-alloy-packed-'
START, SIZE = 0x392c7a0, 529
CALLER = 0x38d3490
FUNCS = {
    START: (SIZE, 'PackedSeqToken', 0),
    0x3897760: (119, '9as_offset17', 0),
    0x38f9750: (213, 'drop_in_place$LT$alloy_sol_types..errors..Error', 11),
    0x4592620: (372, 'const_hex12encode_inner', 17),
    0x47358a0: (319, 'encode_ssse3', 0),
}
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df498: (0x141e264, 'raw_vec12handle_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64dfa60: (0x6500098, 'detect5cache5CACHE'),
    0x64dfa68: (0x5cadd50, 'detect_and_initialize'),
}
DATA = {0x79ec09: b'offset (usize)', 0x455d40: b'0123456789abcdef', 0x4503b0: bytes([15])*16}


def entry(image, caller_size, offset_size):
    table = image.elf.get_section_by_name('.symtab')
    funcs = {}
    for s in table.iter_symbols():
        if s['st_info']['type'] != 'STT_FUNC':
            continue
        if s['st_value'] in funcs:
            raise ValueError(
                f"duplicate function address {s['st_value']:#x}: "
                f"{funcs[s['st_value']].name} and {s.name}")
        funcs[s['st_value']] = s
    caller, = [v for v, f in funcs.items() if '9d_38d349017' in f.name]
    start, = [v for v, f in funcs.items() if 'PackedSeqToken' in f.name and '11decode_from17' in f.name]
    offset, = [v for v, f in funcs.items() if '9as_offset17' in f.name]
    for v, length in ((caller, caller_size), (start, SIZE), (offset, offset_size)):
        require(funcs[v]['st_size'] == length and any(f['start'] == v and f['end'] == v+length
                for f in image.fdes), 'extent')
    call, = [p-1 for p, dest, op in m.references(image.read(caller, caller_size), caller)
             if dest == start and op == 'call']
    return table, funcs, start, dict(start=caller, call_site=caller+call, callee=start, offset_helper=offset,
                                   body=image.read(caller, caller_size).hex(), offset_body=image.read(offset, offset_size).hex())


def run(n, folder):
    ctl = m.Image(folder/'probe2')
    _, _, old, control = entry(ctl, 1023, 83)
    l = m.Image(folder/'probe3')
    syms, funcs, start, caller = entry(l, 1017, 119)
    pers, = [v for v, f in funcs.items() if f.name == 'rust_eh_personality']
    rels = sorted(l.elf.get_section_by_name('.rela.text').iter_relocations(), key=lambda z:z['r_offset'])
    work, rows, links = [(START, start)], [], {}
    for x, y in work:
        if x in links:
            require(links[x] == y, 'split')
            continue
        require(y not in links.values(), 'fold')
        links[x] = y
        size, role, length = FUNCS[x]
        require(funcs[y]['st_size'] == size and role in funcs[y].name, 'symbol')
        tf, t = trees.unwind(n, x, size, length, 0x5cad7b0)
        sf, s = trees.unwind(l, y, size, length, pers)
        require(frames.same(t, s), 'CFA or LSDA')
        a, b = n.read(x, size), l.read(y, size)
        fields = []
        inventory = [z for z in rels if y <= z['r_offset'] < y+size]
        for (i, u, op), (j, v, verb), z in zip(m.references(a,x), m.references(b,y), inventory, strict=True):
            require(i == j == z['r_offset']-y and op == verb, 'instruction')
            kind, add = z['r_info_type'], z['r_addend']
            sym = syms.get_symbol(z['r_info_sym'])
            field = dict(offset=i, width=4, kind=kind, addend=add, symbol=sym.name,
                         base=sym['st_value'], target=u, linked=v)
            if u in GOT:
                addr, tag = GOT[u]
                require(kind == 9 and add == -4 and tag in sym.name and n.relative[u] == addr
                        and l.relative[v] == sym['st_value'], 'GOT')
                field['target_value'] = addr
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == '_Unwind_Resume', 'PLT')
                m.primary.resume(n, u)
                m.primary.resume(l, v)
            else:
                require(v == sym['st_value'] + add + 4, 'link')
                if u in DATA:
                    data = DATA[u]
                    require(kind == 2 and l.read(v, len(data)) == n.read(u, len(data)) == data, 'literal')
                    field['data'] = data.hex()
                else:
                    require(kind == 4 and op == 'call' and u in FUNCS, 'direct edge')
                    work.append((u, v))
            fields.append(field)
        result = compare(b, a, fields)
        require(result['relocation_qualified'], 'text')
        for j in range(len(fields)):
            require(not compare(b, a, fields[:j]+fields[j+1:])['relocation_qualified'], 'omission')
        rows.append(dict(start=x, end=x+size, linked=y, symbol=funcs[y].name, source_offset=0,
                         target_hash=digest(a), source_body_sha256=digest(b), compiled_hex=b.hex(),
                         target_frame=tf, source_frame=sf, comparison=result, relocations=fields,
                         rejected=trees.controls(a, b, x, y, fields)))
    require(links.keys() == FUNCS.keys() and links[0x3897760] == caller['offset_helper'], 'helper closure')
    original = n.read(START, SIZE)
    other = ctl.read(old, SIZE)
    control['packed_hex'] = other.hex()
    control['packed_comparison'] = compare(other, original, rows[0]['relocations'])
    require(control['packed_comparison']['relocation_qualified'], 'same text despite shorter helper')
    require([v for _, v, op in m.references(other, old) if op == 'call'].count(control['offset_helper']) == 2,
            'control calls')
    return dict(records=rows[:1], dependencies=rows[1:], target_sha256=trees.SHA,
                text_sha256=digest(l.elf.get_section_by_name('.text').data()), caller=caller, control=control)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE and len(row['relocations']) == 8 and
            row['comparison']['relocation_qualified'] and row['source_body_sha256'] == bodies_sha, 'packed')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base+'/bodies.bin', base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'392c7a0', component='foundation', dependency='vendored-crates',
                  target='node115', label='Alloy PackedSeqToken decode_from for ABI bytes (0x392c7a0)',
                  start=START, end=START+SIZE, target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='alloy-sol-types 1.6.1, rustc 1.95.0 ThinLTO',
                  boundary_basis='Complete node and rebuilt FDEs, STT_FUNC and eight checked .rela.text fields',
                  evidence=evidence, relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha,evidence:census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    n = m.Image(frames.abi.TARGET)
    require(digest(n.data) == trees.SHA, 'target')
    require(any(f['start'] == CALLER and f['end'] == CALLER+999 for f in n.fdes), 'caller FDE')
    site, = [CALLER+i-1 for i, u, op in m.references(n.read(CALLER, 999), CALLER) if op == 'call' and u == START]
    require(site == 0x38d350f, 'action 9')
    doc = run(n, args.build/'a')
    require(doc == run(n, args.build/'b'), 'repeat')
    body = bytes.fromhex(doc['records'][0]['compiled_hex'])
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, 'replay')
    print('node115', trees.SHA, 'two links', doc['text_sha256'])
    print('caller', hex(site), '999 bytes vs 1017; two-unit control 1023, offset helper 83 vs 119')
    for row in doc['records'] + doc['dependencies']:
        q = row['comparison']
        print(hex(row['start']), hex(row['linked']), q['bytes'], q['raw_equal_bytes'], q['non_relocation_bytes'],
              len(row['relocations']), row['rejected'])


if __name__ == '__main__':
    main()
