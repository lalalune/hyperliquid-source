"""RE-001 #3914. Address and string decoder reached from 0x38bf120."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('frames', ROOT/'research/work-items/RE-001-abi-frames-38d3880/verify.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)
m, abi, require = frames.m, frames.abi, frames.require
digest, compare = abi.digest, abi.compare
WINDOW_PREFIX = 'node115-i3914-abi-string-'
START, SIZE = 0x38d3490, 999
frames.GOT.update({0x64dfca8: 0x16815e0, 0x64df640: 0x141ca00,
                   0x64df498: 0x141e264, 0x64df480: 0x6355830})


def symbol(l, size):
    syms = l.elf.get_section_by_name('.symtab')
    funcs = {f['st_value']: f for f in syms.iter_symbols() if f['st_info']['type'] == 'STT_FUNC'}
    candidates = [v for v, f in funcs.items() if '9d_38d349017' in f.name]
    require(len(candidates) == 1, 'probe symbol')
    at = candidates[0]
    require(funcs[at]['st_size'] == size and
            any(r['start'] == at and r['end'] == at+size for r in l.fdes), 'probe extent')
    return at, syms, funcs


def dependency(n, l, funcs, syms, rels, calls, key, packet, lsda_size, pers):
    """Check this link against the earlier standalone helper and its target operands."""
    directory = ROOT/'research/work-items'/packet
    spec = importlib.util.spec_from_file_location('reference', directory/'census.py')
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    prior = json.loads((directory/'census.json').read_text())
    record, = prior['records']
    size, y = ref.SIZE, calls[key]
    require(prior['target_sha256'] == abi.TARGET_SHA and ref.START == key and
            record['start'] == key and record['end'] == key+size, 'helper reference')
    require(funcs[y]['st_size'] == size, 'helper symbol')
    tf, t = frames.trees.unwind(n, key, size, lsda_size, 0x5cad7b0 if lsda_size else 0)
    sf, s = frames.trees.unwind(l, y, size, lsda_size, pers if lsda_size else 0)
    require(frames.same(t, s), 'helper unwind')
    a, b = n.read(key, size), l.read(y, size)
    local = sorted((z for z in rels if y <= z['r_offset'] < y+size), key=lambda z:z['r_offset'])
    fields, edges, callees = [], {}, {}
    for (i, u, op), (j, v, verb), z, old in zip(
            m.references(a, key), m.references(b, y), local, record['relocations'], strict=True):
        kind, add = z['r_info_type'], z['r_addend']
        sym = syms.get_symbol(z['r_info_sym'])
        require(i == j == z['r_offset']-y == old['offset'] and op == verb and
                u == old['target'] and kind == old['kind'], 'helper operand')
        field = dict(offset=i, width=4, kind=kind, addend=add, target=u, linked=v, symbol=sym.name)
        if kind == 9:
            require(op == 'call' and add == -4 and sym.name == old['symbol'], 'GOT symbol')
            if u in ref.IMPORTS:
                for image, slot in ((n, u), (l, v)):
                    frames.trees.filt.imported(image, slot, ref.IMPORTS[u])
            else:
                addr, tag = ref.GOT[u]
                require(tag in sym.name and n.relative[u] == addr and
                        l.relative[v] == sym['st_value'], 'GOT target')
                field['values'] = [addr, l.relative[v]]
                callees[addr] = l.relative[v]
        elif u == m.PLT:
            require(kind == 4 and sym.name == '_Unwind_Resume' and add == -4, 'resume')
            m.primary.resume(n, u)
            m.primary.resume(l, v)
        else:
            require(v == sym['st_value'] + add + 4, 'helper displacement')
            if kind == 4:
                tag = ref.FUNCS[u][1] if hasattr(ref, 'FUNCS') else ref.DIRECT[u]
                if u == 0x4592620:
                    tag = 'const_hex6encode17'
                    field['symbol_role'] = funcs[v].name
                require(op == 'call' and tag in funcs[v].name and u in n.index,
                        f'helper callee {u:x} {tag}')
                callees[u] = v
            elif u in ref.DATA:
                literal = ref.DATA[u]
                require(kind == 2 and l.read(v, len(literal)) == n.read(u, len(literal)) == literal,
                        'error literal')
                field['literal'] = literal.hex()
            else:
                require(kind == 2 and u in ref.LOCATIONS, 'error location')
                field['locations'] = [ref.location(image, addr, *ref.LOCATIONS[u])
                                      for image, addr in ((n, u), (l, v))]
        require(edges.setdefault(u, v) == v, 'split helper edge')
        fields.append(field)
    result = compare(b, a, fields)
    require(result['relocation_qualified'], 'helper body')
    # The two grow_one sites have the same Rust role but different strides.
    if key == 0x3897e00:
        for addr, child, scale, args in [
            (0x14502d0, 0x1450330, '49c1e605', '41b80100000041b920000000'),
            (0x5bc3d60, 0x5bc3dc0, '4c8d34cd00000000', '41b80800000041b908000000'),
        ]:
            require(m.dest(n.read(addr, 88), addr, 42) == child and
                    bytes.fromhex(scale) in n.read(child, 18) and
                    l.read(callees[addr]+38, 12).hex() == args, 'growth element size')
    for target, linked in callees.items():
        require(calls.get(target, linked) == linked, 'split helper')
    return dict(start=key, linked=y, comparison=result, fields=fields, target_frame=tf,
                source_frame=sf, callees=frames.helper_rows(n, l, funcs, rels, callees))


def run(n, directory):
    control = m.Image(directory/'control')
    old, _, _ = symbol(control, 1020)
    l = m.Image(directory/'probe')
    y, syms, funcs = symbol(l, SIZE)
    pers, = [v for v, f in funcs.items() if f.name == 'rust_eh_personality']
    x = START
    a, b = n.read(x, SIZE), l.read(y, SIZE)
    bounds, left = frames.decode(a, x)
    other, right = frames.decode(b, y)
    require(bounds == other and left.keys() == right.keys(), 'field alignment')
    tf, t = frames.frame(n, x, SIZE, 0x5cad7b0, bounds)
    sf, s = frames.frame(l, y, SIZE, pers, other)
    require(frames.same(t, s), 'CFI and exceptions')
    frames.pads(tf['sites'], left)
    # Reuse the verified panic/drop roles of the adjacent (uint64) decoder.
    prior = json.loads((abi.PACKET/'records.json').read_text())
    roles = prior['records'][1]['relocations']
    targets = prior['operand_targets']

    def role(kind, name, dest):
        key = name + '@1'
        require(targets.setdefault(key, hex(dest)) == hex(dest), 'binding conflict')
        return dict(kind=kind, symbol=key)

    packed = role(4, '_ZN98_$LT$alloy_sol_types..abi..token..PackedSeqToken$u20$as$u20$'
                  'alloy_sol_types..abi..token..Token$GT$11decode_fromE', 0x392c7a0)
    check = role(9, '_RNvNtNtCsgEmfK2I1SDS_4core3str8converts9from_utf8', 0x64dfca8)
    text = role(9, '_RNvMNtCslNYArtu3iFV_5alloc6stringNtB2_6String15from_utf8_lossy', 0x64df640)
    error = role(9, '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', 0x64df498)
    alloc = role(9, '_rjem_malloc', 0x64df480)
    copy = role(9, 'memcpy', 0x64df508)
    fail = role(4, '_ZN11core_writer13invalid_tupleE', 0x3897e00)
    roles[7] = role(4, '_ZN11core_writer13panic_messageE', 0x452a890)
    expected = [roles[1], roles[1], packed, check, text, error, alloc, copy, fail, roles[1], *roles[2:]]
    rels = sorted((r for r in l.elf.get_section_by_name('.rela.text').iter_relocations()
                   if y <= r['r_offset'] < y+SIZE), key=lambda r:r['r_offset'])
    fields, links, rejected = [], {}, 0
    for i, rel, role in zip(left, rels, expected, strict=True):
        off, op, u = left[i]
        v = right[i][2]
        kind, add = rel['r_info_type'], rel['r_addend']
        require((off, op) == right[i][:2] and i == rel['r_offset']-y and kind == role['kind'], 'relocation')
        sym = syms.get_symbol(rel['r_info_sym'])
        def resolve(p, q):
            return frames.bind(n, l, role, p, q, sym, add, op, funcs, prior['operand_targets'])
        key, pair = resolve(u, v)
        require(links.setdefault(key, pair) == pair, 'split')
        for p, q in ((u^1, v), (u, v^1)):
            try:
                resolve(p, q)
            except (ValueError, KeyError):
                rejected += 1
            else:
                raise ValueError('redirected destination')
        fields.append(dict(offset=i, width=4, kind=kind, addend=add, symbol=sym.name,
                           base=sym['st_value'], target=u, linked=v, role=key))
    result = compare(b, a, fields)
    require(result['relocation_qualified'] and len(fields) == 20, 'body')
    for j in range(len(fields)):
        require(not compare(b, a, fields[:j]+fields[j+1:])['relocation_qualified'], 'omission')
        rejected += 1
    for i in range(SIZE):
        if not any(f['offset'] <= i < f['offset']+4 for f in fields):
            require(not compare(frames.mutated(b, i), a, fields)['relocation_qualified'], 'corrupt byte')
            rejected += 1
    for j, block in enumerate(s):
        for i in range(len(block)):
            changed = list(s)
            changed[j] = frames.mutated(block, i)
            require(not frames.same(t, tuple(changed)), 'frame mutation')
            rejected += 1
    for length in (SIZE-1, SIZE+1):
        for image, start in ((n, x), (l, y)):
            require(abi.rejected(lambda: image.extent(start, length)), 'extent control')
            rejected += 1
    calls = {frames.GOT.get(f['target'], f['target']):
             l.relative[f['linked']] if f['kind'] == 9 else f['linked'] for f in fields
             if left[f['offset']][1] == 'call' and f['target'] not in (m.PLT, 0x64df508)}
    all_rels = list(l.elf.get_section_by_name('.rela.text').iter_relocations())
    helpers = frames.helper_rows(n, l, funcs, all_rels, calls)
    joined = [dependency(n, l, funcs, syms, all_rels, calls, key, packet, length, pers)
              for key, packet, length in [(0x392c7a0, 'RE-001-abi-packed-392c7a0', 0),
                                          (0x3897e00, 'RE-001-abi-error-3897e00', 69)]]
    require(all(f['linked'] == calls[0x38f9750] for f in joined[0]['fields']
                if f['target'] == 0x38f9750), 'shared error drop')
    cache = [frames.cache(image, start) for image, start in ((n, 0x1560a40), (l, calls[0x1560a40]))]
    require(cache[0]['calls'] == [0x1568980, 0x155fd80, 0x5c87d50], 'Once targets')
    for dest, tag in zip(cache[1]['calls'], ['vtable.shim', 'call_once_force', '4Once4call'], strict=True):
        require(tag in funcs[dest].name, 'Once symbol')
    row = dict(start=x, end=x+SIZE, linked=y, symbol=funcs[y].name, source_offset=0,
               target_hash=digest(a), source_body_sha256=digest(b), target_frame=tf,
               source_frame=sf, comparison=result, relocations=fields, rejected=rejected)
    return dict(records=[row], target_sha256=abi.TARGET_SHA, helpers=helpers, joined=joined, cache=cache,
                text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                control=dict(start=old, body=control.read(old, 1020).hex())), b


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start']==START and row['end']==START+SIZE and len(row['relocations'])==20
            and row['comparison']['relocation_qualified'] and row['source_body_sha256']==bodies_sha,
            'tuple record')
    base = HERE.relative_to(ROOT).as_posix()
    binary,evidence = base+'/bodies.bin',base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'38d3490',component='l1-shared',target='node115',
                  label='CoreWriter action 9 ABI decode (address,string) (0x38d3490)',
                  start=START,end=START+SIZE,target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='Independent Rust 1.95.0 ThinLTO probe',
                  boundary_basis='Complete node and linked FDEs, STT_FUNC and twenty checked .rela.text fields',
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={binary:bodies_sha,evidence:census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    n = m.Image(abi.TARGET)
    require(digest(n.data) == abi.TARGET_SHA, 'target')
    n.index = {r['start']: r for r in n.fdes}
    require(n.index[0x38bf120]['end'] == 0x38c044c, 'dispatcher')
    code = n.read(0x38bfdb6, 55)
    _, refs = frames.decode(code, 0x38bfdb6)
    require(list(refs.values()) == [(6, 'call', 0x38bee80), (33, 'call', START)], 'xref')
    branches = [i.operands[0].imm for i in frames.DIS.disasm(code, 0x38bfdb6) if i.mnemonic == 'je']
    require(branches == [0x38c0323]*2, 'shared rejection')
    doc, body = run(n, args.build/'a')
    require((doc, body) == run(n, args.build/'b'), 'repeat')
    doc['caller_hex'] = code.hex()
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, 'replay')
    row, = doc['records']
    print('node115', abi.TARGET_SHA, 'two links', doc['text_sha256'])
    print('0x38bfdd7 -> 0x38d3490', hex(row['linked']), row['comparison']['raw_equal_bytes'],
          'raw of 999', row['comparison']['non_relocation_bytes'], 'outside 20 fields')
    print(row['rejected'], 'rejected per link, control', len(doc['control']['body'])//2)
    for f in row['relocations']:
        print(hex(f['offset']), f['kind'], hex(f['target']), hex(f['linked']), f['role'])
    for helper in doc['joined']:
        r = helper['comparison']
        print('joined', hex(helper['start']), hex(helper['linked']), r['raw_equal_bytes'],
              'raw of', r['bytes'], r['non_relocation_bytes'], 'outside', len(helper['fields']), 'fields')
    for k, v in doc['helpers'].items():
        print(hex(k), v['target_length'], v['source_length'], v.get('differences', 'extent'))


if __name__ == '__main__':
    main()
