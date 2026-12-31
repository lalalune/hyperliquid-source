"""RE-001 #3914. Rebuild both key collectors called by vote quorum."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-agent-edges-3900d60'))
from edges import IMPORTS, SLOTS, compare, data, digest, m, require, trees

WINDOW_PREFIX = "node115-i3914-round-set-22c0240"
START = 0x22c0240
ADDRESS = 0x22bc500
MATCH = {
    START: (1123, '9from_iter17'), ADDRESS: (1177, '9from_iter17'),
    0x1cdcdb0: (2121, '9bulk_push17'), 0x26c8910: (238, 'insertion_sort_shift_left'),
    0x26d28e0: (257, 'insertion_sort_shift_left'),
    0x3df8160: (1683, 'drift4sort'), 0x14f2f50: (1763, 'drift4sort'),
}
OPEN = {
    0x238dfe0: (545, 5, '4step17'), 0x2387b20: (534, 5, '4step17'),
    0x231e050: (142, 117, 'do_reserve_and_handle'), 0x231dc90: (233, 177, 'finish_grow'),
    0x1cec4a0: (1755, 2215, '9bulk_push17'),
    0x36e3320: (266, 285, 'driftsort_main'), 0x152d5e0: (326, 317, 'driftsort_main'),
    0x42e26a0: (1524, 3282, 'quicksort'), 0x14d6220: (1463, 3259, 'quicksort'),
}
STRINGS = {0x5cd6a8: 25, 0x5cd888: 39}
PLACED = {
    0x238dfe0: ('sysroot-peer-relocations/placed.bin', 118959),
    0x2387b20: ('wave20-mono-link/linked-code.bin', 5969),
    0x231e050: ('sort-reverse-link/linked-code.bin', 2354),
    0x231dc90: ('alloc-vector-link/linked-code.bin', 25153),
    0x1cec4a0: ('btree-bulk-link/linked-code.bin', 7492),
    0x36e3320: ('driftsort-fields/placed.bin', 6197),
    0x152d5e0: ('hashbrown-collections-drift-link/linked-code.bin', 569),
    0x42e26a0: ('hashbrown-collections-quicksort-link/linked-code.bin', 303806),
    0x14d6220: ('hashbrown-collections-quicksort-link/linked-code.bin', 0),
}
SORT = {
    0x64e0e68: (0x152d5e0, 'driftsort_main'), 0x64e4e18: (0x36e3320, 'driftsort_main'),
    0x64e98a0: (0x42e26a0, 'quicksort'), 0x64e02f0: (0x14d6220, 'quicksort'),
}
GOT = {**SLOTS, **SORT}


def unwind(image, va, size, personality):
    length = {1123:40, 1177:35, 2121:45}.get(size, 0)
    return trees.unwind(image, va, size, length, personality)


def root(image):
    funcs = [s for s in image.elf.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC']
    keys = [s for s in funcs if 'BTreeSet' in s.name and '9from_iter17' in s.name]
    require(len(keys)==2, 'collector count')
    return sorted(keys, key=lambda s:s['st_size']), {s['st_value']:s for s in funcs}


def run(n, folder):
    control = m.Image(folder/'control')
    (old, other), _ = root(control)
    size, at = old['st_size'], old['st_value']
    require((size,other['st_size'])==(1117,1171) and
            any(f['start']==at and f['end']==at+size for f in control.fdes), 'control')
    l = m.Image(folder/'probe')
    (keys, addresses), functions = root(l)
    for role, length, dest, expected in [
            ('11digest_keys17',230,keys,[0xd9]), ('11clear_votes17',816,addresses,[0x167,0x297])]:
        caller, = [s for s in functions.values() if role in s.name]
        start = caller['st_value']
        require(caller['st_size']==length and
                [i for i,u,op in m.references(l.read(start,length),start)
                 if u==dest['st_value'] and op=='call']==expected, 'call context')
    personality, = [v for v,s in functions.items() if s.name == 'rust_eh_personality']
    syms = l.elf.get_section_by_name('.symtab')
    rels = list(l.elf.get_section_by_name('.rela.text').iter_relocations())
    index = {r['start']: r for r in l.fdes}
    work = [(START, keys['st_value']), (ADDRESS, addresses['st_value'])]
    seen, rows, gaps, constants = {}, [], [], {}
    for x, y in work:
        if x in seen:
            require(seen[x] == y, 'split')
            continue
        require(y not in seen.values(), 'fold')
        seen[x] = y
        symbol = functions[y]
        length = n.index[x]['end'] - x
        span = index[y]['end'] - y
        require(span == symbol['st_size'], 'symbol extent')
        a, b = n.read(x, length), l.read(y, span)
        if x in OPEN:
            a_len, b_len, role = OPEN[x]
            require(length==a_len and span==b_len and role in symbol.name, 'callee gap')
            extra = {}
            # Follow one edge through each differing wrapper. No comparison
            # credit for any wrapper even where the next body qualifies.
            steps = {0x2387b20:502, 0x238dfe0:513}
            follow = {0x231e050:(0x60,0x3f,0x231dc90),
                      0x36e3320:(0x9e,0xb8,0x3df8160), 0x152d5e0:(0xc1,0xdf,0x14f2f50)}
            if x in steps or x in follow:
                offset = 1 if x in steps else follow[x][1]
                dest = m.dest(b, y, offset)
                rel, = [r for r in rels if r['r_offset']==y+offset]
                entry = functions[dest]
                sym = syms.get_symbol(rel['r_info_sym'])
                require(rel['r_info_type']==4 and sym['st_value']+rel['r_addend']+4==dest,
                        'gap relocation')
                if x in steps:
                    require(b[0]==0xe9 and 'btree..map..Iter' in entry.name and
                            '4next17' in entry.name and index[dest]['end']==dest+steps[x] and
                            entry['st_size']==steps[x], 'tree step')
                    extra.update(next_hex=l.read(dest,steps[x]).hex())
                else:
                    pos, _, address = follow[x]
                    require(a[pos-1]==b[offset-1]==0xe8 and m.dest(a,x,pos)==address, 'helper')
                    work.append((address,dest))
                extra.update(edge_offset=offset, endpoint=dest, endpoint_symbol=entry.name)
            packet, off = PLACED[x]
            path = f'research/work-items/RE-002-node115-{packet}'
            placed = (ROOT/path).read_bytes()[off:off+length]
            require(placed==a, 'separate placement')
            gaps.append(dict(**extra, placement_path=path, placement_offset=off, placed_sha256=digest(placed),
                             start=x, linked=y, symbol=symbol.name, target_hash=digest(a),
                             target_length=length, source_length=span, compiled_hex=b.hex()))
            continue
        expected, tag = MATCH[x]
        require(length == span == expected and tag in symbol.name, 'function identity')
        tf, left = unwind(n, x, length, 0x5cad7b0)
        sf, right = unwind(l, y, length, personality)
        pad = len(right[1])-len(left[1])
        require(left[0]==right[0] and left[2:]==right[2:] and pad in (-4,0,4)
                and left[1]+bytes(max(0,pad))==right[1]+bytes(max(0,-pad)), f'frame {x:x}')
        fields = []
        inventory = sorted((r for r in rels if y <= r['r_offset'] < y+span), key=lambda r:r['r_offset'])
        for (i,u,op), (j,v,verb), r in zip(m.references(a,x), m.references(b,y), inventory, strict=True):
            require(i==j==r['r_offset']-y and op==verb, 'operand alignment')
            s = syms.get_symbol(r['r_info_sym'])
            kind, add = r['r_info_type'], r['r_addend']
            row = dict(offset=i, width=4, target=u, linked=v, type=kind, symbol=s.name,
                       base=s['st_value'], addend=add)
            if u in IMPORTS:
                require(kind==9 and add==-4 and s.name==IMPORTS[u], 'import')
                for image, slot in ((n,u),(l,v)):
                    trees.filt.imported(image,slot,s.name)
            elif u in GOT:
                addr, role = GOT[u]
                require(kind==9 and add==-4 and role in s.name and n.relative[u]==addr
                        and l.relative[v]==s['st_value'], 'local GOT')
                row.update(target_fn=addr, linked_fn=l.relative[v])
                if u in SORT:
                    work.append((addr, l.relative[v]))
            elif u == m.PLT:
                require(kind==4 and add==-4 and s.name=='_Unwind_Resume', 'PLT')
                m.primary.resume(n,u)
                m.primary.resume(l,v)
            else:
                require(s['st_value']+add+4==v, 'relocation resolution')
                if u in MATCH or u in OPEN:
                    require(kind==4 and op=='call', 'direct branch')
                    if s['st_info']['type']=='STT_SECTION':
                        require(l.elf.get_section(s['st_shndx']).name=='.text','section')
                    else:
                        require(add==-4 and s.name==functions[v].name, 'call symbol')
                    work.append((u,v))
                else:
                    require(kind==2 and op=='lea', 'data reference')
                    if u in STRINGS:
                        value = n.read(u, STRINGS[u])
                        require(value==l.read(v,len(value)), 'assertion message')
                        value = value.decode()
                    else:
                        value = data(n,l,u,v)
                    require(constants.setdefault(u,value)==value,'data consistency')
            fields.append(row)
        q = compare(b,a,fields)
        require(q['relocation_qualified'], f'non-field mismatch {x:x}')
        for k in range(len(fields)):
            require(not compare(b,a,fields[:k]+fields[k+1:])['relocation_qualified'], 'field omission')
        rows.append(dict(start=x, end=x+length, linked=y, target_hash=digest(a),
                         source_body_sha256=digest(b), compiled_hex=b.hex(), symbol=symbol.name,
                         target_frame=tf, source_frame=sf, relocations=fields, comparison=q,
                         rejected=trees.controls(a,b,x,y,fields)))
    require(seen.keys()==MATCH.keys()|OPEN.keys() and len(constants)==7, 'closure')
    rows[0]['source_offset'] = 0
    return dict(target_sha256=trees.SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                baseline=dict(length=size, linked=at, compiled_hex=control.read(at,size).hex(),
                              address_length=other['st_size'], address_linked=other['st_value'],
                              address_hex=control.read(other['st_value'],other['st_size']).hex()),
                records=rows[:1], dependencies=rows[1:], unmatched=gaps, constants=constants)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 13
            and r['start']==START and r['end']==START+1123 and r['source_body_sha256']==bodies_sha,
            'selected set')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX, component='l1-shared', dependency='rust-alloc', target='node115',
        label='BTreeSet of 32-byte quorum keys (0x22c0240)',
        start=START, end=START+1123, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=1123, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked FDEs, STT_FUNC and thirteen checked .rela.text fields',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha, evidence:census_sha})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    n = m.Image(ROOT/'artifacts/node/115/hl-node')
    require(digest(n.data)==trees.SHA, 'target')
    n.index = {f['start']:f for f in n.fdes}
    caller = 0x28a9b70
    require(n.index[caller]['end']==caller+561 and
            [(i,u) for i,u,op in m.references(n.read(caller,561),caller)
             if u in (START,ADDRESS) and op=='call']==[(0xdc,START),(0x1d7,ADDRESS)],
            'quorum xrefs')
    # Both collectors reserve layout (1, width) at a direct call to the
    # same vector helper. Interchanging the two projections must fail.
    for start, off, width in [(START,0x2de,32), (ADDRESS,0x336,20)]:
        body = n.read(start, n.index[start]['end']-start)
        require(m.dest(body,start,off)==0x231e050 and body[off-1]==0xe8 and
                body[off-18:off-7]==bytes.fromhex('b90100000041b8')+width.to_bytes(4,'little'),
                'vector layout')
    doc = run(n,args.build/'first')
    require(doc==run(n,args.build/'second'), 'repeat')
    body = bytes.fromhex(doc['records'][0]['compiled_hex'])
    for name,blob in [('bodies.bin',body),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob, 'replay')
    print('node115',trees.SHA,'two links',doc['text_sha256'], flush=True)
    print('baseline',doc['baseline']['length'],'bytes', flush=True)
    for r in doc['records']+doc['dependencies']:
        q = r['comparison']
        print(hex(r['start']),hex(r['linked']),q['raw_equal_bytes'],'raw of',q['bytes'],
              q['non_relocation_bytes'],'outside',len(r['relocations']),'fields',
              r['rejected'],'mutations rejected', flush=True)
        for f in r['relocations']:
            print(hex(f['offset']),f['type'],hex(f['target']),hex(f['linked']), flush=True)
    for r in doc['unmatched']:
        print('open',hex(r['start']),r['target_length'],hex(r['linked']),r['source_length'], flush=True)


if __name__ == '__main__':
    main()
