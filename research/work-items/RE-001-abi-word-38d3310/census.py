"""RE-001 #3914. One-word ABI decoder reached from 0x4345480."""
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
WINDOW_PREFIX = 'node115-i3914-abi-wide-'
START, SIZE = 0x38d3310, 380


def symbol(l, size):
    syms = l.elf.get_section_by_name('.symtab')
    funcs = {f['st_value']: f for f in syms.iter_symbols() if f['st_info']['type'] == 'STT_FUNC'}
    matches = [v for v, f in funcs.items() if '11decode_word17' in f.name]
    require(len(matches) == 1, 'decode_word symbol count')
    at = matches[0]
    require(funcs[at]['st_size'] == size and
            any(r['start'] == at and r['end'] == at+size for r in l.fdes), 'probe extent')
    return at, syms, funcs


def run(n, directory):
    control = m.Image(directory/'probe2')
    old, _, _ = symbol(control, 470)
    l = m.Image(directory/'probe3')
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
    # The adjacent (uint64) function calls a shared decoder then drops
    # the error. Here three drop calls precede the same panic-path roles.
    prior = json.loads((abi.PACKET/'records.json').read_text())
    roles = prior['records'][1]['relocations']
    expected = [roles[1]]*3 + roles[2:]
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
    require(result['relocation_qualified'] and len(fields) == 13, 'body')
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
             if left[f['offset']][1] == 'call' and f['target'] != m.PLT}
    helpers = frames.helper_rows(n, l, funcs, list(l.elf.get_section_by_name('.rela.text').iter_relocations()), calls)
    row = dict(start=x, end=x+SIZE, linked=y, symbol=funcs[y].name, source_offset=0,
               target_hash=digest(a), source_body_sha256=digest(b), target_frame=tf,
               source_frame=sf, comparison=result, relocations=fields, rejected=rejected)
    return dict(records=[row], target_sha256=abi.TARGET_SHA, helpers=helpers,
                text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                control=dict(start=old, body=control.read(old, 470).hex())), b


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start']==START and row['end']==START+SIZE and len(row['relocations'])==13
            and row['comparison']['relocation_qualified'] and row['source_body_sha256']==bodies_sha,
            'word record')
    base = HERE.relative_to(ROOT).as_posix()
    binary,evidence = base+'/bodies.bin',base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'38d3310',component='l1-shared',target='node115',
                  label='ABI word decode with guarded 256-bit conversion (0x38d3310)',
                  start=START,end=START+SIZE,target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='Independent Rust 1.95.0 ThinLTO probe',
                  boundary_basis='Complete node and linked FDEs, STT_FUNC and thirteen checked .rela.text fields',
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
    require(n.index[0x4345480]['end'] == 0x434ab9a and
            n.read(0x7caaef, 17) == b'utils::abi_decode', 'caller')
    code = n.read(0x434687d, 32)
    _, refs = frames.decode(code, 0x434687d)
    require(list(refs.values()) == [(0, 'lea', 0x7caaef), (27, 'call', START)], 'xref')
    doc, body = run(n, args.build/'a')
    require((doc, body) == run(n, args.build/'b'), 'repeat')
    doc['caller_hex'] = code.hex()
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, 'replay')
    row, = doc['records']
    print('node115', abi.TARGET_SHA, 'two links', doc['text_sha256'])
    print('0x4346898 -> 0x38d3310', hex(row['linked']), row['comparison']['raw_equal_bytes'],
          'raw of 380', row['comparison']['non_relocation_bytes'], 'outside 13 fields')
    print(row['rejected'], 'rejected per link, control', len(doc['control']['body'])//2)
    for f in row['relocations']:
        print(hex(f['offset']), f['kind'], hex(f['target']), hex(f['linked']), f['role'])
    for k, v in doc['helpers'].items():
        print(hex(k), v['target_length'], v['source_length'], v.get('differences', 'extent'))


if __name__ == '__main__':
    main()
