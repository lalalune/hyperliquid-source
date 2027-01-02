"""RE-001 #3914. Check the collection of selected vote addresses in one link."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-agent-edges-3900d60'))
from edges import IMPORTS, SLOTS, compare, data, digest, m, require, trees

WINDOW_PREFIX = "node115-i3914-round-set-22bc500"
START = 0x22bc500
MATCH = {
    START: (1177, '9from_iter17'), 0x1cdcdb0: (2121, '9bulk_push17'),
    0x26c8910: (238, 'insertion_sort_shift_left'), 0x152d5e0: (326, 'driftsort_main'),
}
OPEN = {
    0x2387b20: (534, 5, '4step17'), 0x231e050: (142, 117, 'do_reserve_and_handle'),
    0x231dc90: (233, 177, 'finish_grow'), 0x14f2f50: (1763, 1747, 'drift4sort'),
}
STRINGS = {0x5cd6a8: 25, 0x5cd888: 39}
PLACED = {
    0x2387b20: ('RE-002-node115-wave20-mono-link', 5969),
    0x231e050: ('RE-002-node115-sort-reverse-link', 2354),
    0x231dc90: ('RE-002-node115-alloc-vector-link', 25153),
    0x14f2f50: ('RE-002-node115-core-sort-link', 9732),
}
GOT = {**SLOTS, 0x64e0e68: (0x152d5e0, 'driftsort_main')}


def unwind(image, va, size, personality):
    length = {1177:35, 2121:45, 326:17}.get(size, 0)
    return trees.unwind(image, va, size, length, personality)


def root(image):
    funcs = [s for s in image.elf.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC']
    fn, = [s for s in funcs if 'BTreeSet' in s.name and '9from_iter17' in s.name]
    by_addr = {}
    for s in funcs:
        if s['st_value'] in by_addr:
            raise ValueError("duplicate function address %#x" % s['st_value'])
        by_addr[s['st_value']] = s
    return fn, by_addr


def run(n, folder):
    control = m.Image(folder/'control')
    old, _ = root(control)
    size, at = old['st_size'], old['st_value']
    require(size == 1171 and any(f['start']==at and f['end']==at+size for f in control.fdes),
            'baseline extent')
    l = m.Image(folder/'probe')
    fn, functions = root(l)
    caller, = [s for s in functions.values() if '11clear_votes17' in s.name]
    start = caller['st_value']
    require(caller['st_size']==814 and
            [i for i,u,op in m.references(l.read(start,814),start)
             if u==fn['st_value'] and op=='call']==[0x166,0x295], 'tracker calls')
    personality, = [v for v,s in functions.items() if s.name == 'rust_eh_personality']
    syms = l.elf.get_section_by_name('.symtab')
    rels = list(l.elf.get_section_by_name('.rela.text').iter_relocations())
    index = {r['start']: r for r in l.fdes}
    work = [(START, fn['st_value'])]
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
            if x in (0x2387b20, 0x231e050):
                # The former reaches Iter::next through a tail jump, the latter
                # calls a specialized finish_grow. Check both relocations.
                offset = 1 if x == 0x2387b20 else 0x3f
                dest = m.dest(b, y, offset)
                rel, = [r for r in rels if r['r_offset']==y+offset]
                entry = functions[dest]
                sym = syms.get_symbol(rel['r_info_sym'])
                require(rel['r_info_type']==4 and sym['st_value']+rel['r_addend']+4==dest,
                        'gap relocation')
                if x == 0x2387b20:
                    require(b[0]==0xe9 and 'btree..map..Iter' in entry.name and
                            '4next17' in entry.name and index[dest]['end']==dest+502 and
                            entry['st_size']==502, 'tree step')
                    extra.update(next_hex=l.read(dest,502).hex())
                else:
                    require(b[offset-1]==0xe8 and m.dest(a,x,0x60)==0x231dc90, 'growth')
                    work.append((0x231dc90,dest))
                extra.update(edge_offset=offset, endpoint=dest, endpoint_symbol=entry.name)
            packet, off = PLACED[x]
            path = f'research/work-items/{packet}/linked-code.bin'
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
                if addr == 0x152d5e0:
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
        require(q['relocation_qualified'], 'non-field mismatch')
        for k in range(len(fields)):
            require(not compare(b,a,fields[:k]+fields[k+1:])['relocation_qualified'], 'field omission')
        rows.append(dict(start=x, end=x+length, linked=y, target_hash=digest(a),
                         source_body_sha256=digest(b), compiled_hex=b.hex(), symbol=symbol.name,
                         target_frame=tf, source_frame=sf, relocations=fields, comparison=q,
                         rejected=trees.controls(a,b,x,y,fields)))
    require(seen.keys()==MATCH.keys()|OPEN.keys() and len(constants)==7, 'closure')
    rows[0]['source_offset'] = 0
    return dict(target_sha256=trees.SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                baseline=dict(length=size, linked=at, compiled_hex=control.read(at,size).hex()),
                records=rows[:1], dependencies=rows[1:], unmatched=gaps, constants=constants)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 13
            and r['start']==START and r['end']==START+1177 and r['source_body_sha256']==bodies_sha,
            'selected set')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX, component='l1-shared', dependency='rust-alloc', target='node115',
        label='BTreeSet from inline collection of selected vote addresses (0x22bc500)',
        start=START, end=START+1177, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=1177, body_sha256=bodies_sha),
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
    for caller, size, expected in [(0x28abef0,1433,[0x298,0x4d5]), (0x28a9b70,561,[0x1d7])]:
        require(n.index[caller]['end']==caller+size and
                [i for i,u,op in m.references(n.read(caller,size),caller)
                 if u==START and op=='call']==expected,'tracker xrefs')
    # The response-set twin has the same instruction shapes. Distinguish
    # the tree builder and the separate large-sort specialization.
    twin = 0x22bdb00
    require(n.index[twin]['end']==twin+1177, 'twin range')
    redirects = {}
    for (i,a,op),(j,b,verb) in zip(m.references(n.read(START,1177),START),
                                   m.references(n.read(twin,1177),twin),strict=True):
        require((i,op)==(j,verb),'twin operand')
        if a != b:
            redirects[i] = (a,b)
    require(redirects=={0x3ca:(0x1cdcdb0,0x1cf4750),0x457:(0x64e0e68,0x64e4e08)}
            and n.relative[0x64e4e08]==0x36e2eb0, 'wrong collector')
    doc = run(n,args.build/'first')
    require(doc==run(n,args.build/'second'), 'repeat')
    body = bytes.fromhex(doc['records'][0]['compiled_hex'])
    for name,blob in [('bodies.bin',body),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob, 'replay')
    print('node115',trees.SHA,'two links',doc['text_sha256'])
    print('baseline',doc['baseline']['length'],'bytes')
    for r in doc['records']+doc['dependencies']:
        q = r['comparison']
        print(hex(r['start']),hex(r['linked']),q['raw_equal_bytes'],'raw of',q['bytes'],
              q['non_relocation_bytes'],'outside',len(r['relocations']),'fields',
              r['rejected'],'mutations rejected')
        for f in r['relocations']:
            print(hex(f['offset']),f['type'],hex(f['target']),hex(f['linked']))
    for r in doc['unmatched']:
        print('open',hex(r['start']),r['target_length'],hex(r['linked']),r['source_length'])


if __name__ == '__main__':
    main()
