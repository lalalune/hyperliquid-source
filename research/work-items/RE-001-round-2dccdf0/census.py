"""RE-001 #3914. Follow both storage paths of round removal in the same link."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-agent-edges-3900d60'))
from edges import IMPORTS, SLOTS, compare, data, digest, m, require, trees

WINDOW_PREFIX = "node115-i3914-round-remove-"
START = 0x2dccdf0
MATCH = {
    START: (581, '6remove17'), 0x26e0340: (240, '9remove_kv17'),
    0x24e4230: (657, '9wrap_copy17'), 0x1d5dbc0: (706, '18remove_kv_tracking17'),
    0x1d5b770: (2694, '14remove_leaf_kv17'), 0x1cc07c0: (683, '15bulk_steal_left17'),
    0x1cc2690: (786, '16bulk_steal_right17'),
}
OPEN = {0x26ac7b0: 954, 0x1c56b50: 908}
# Lengths from the immediate arguments or adjacent literal boundaries.
STRINGS = {0x5cd74b: 61, 0x5cd788: 33, 0x5cd7a9: 40, 0x5cd806: 40,
           0x5cd855: 51, 0x5cd888: 39, 0x5cd8af: 50, 0x5cd8e1: 40,
           0x5cd909: 142, 0x5cd997: 42}


def unwind(image, va, size, personality):
    if size not in (240, 2694):
        return trees.unwind(image, va, size, 0, personality)
    frame = image.extent(va, size)
    cie, fde = (bytes.fromhex(frame[k + '_hex']) for k in ('cie', 'fde'))
    slot = m.dest(cie, frame['cie'], 19) - 4
    require(image.relative[slot] == personality, 'personality')
    length, sites = (32, 22) if size == 240 else (44, 35)
    table = image.read(frame['lsda'], length)
    require(table[:5] == bytes([255, 155, length-3, 1, sites]), 'exception table')
    frame.update(slot=slot, personality=personality, lsda_hex=table.hex())
    return frame, (cie[:19]+cie[23:], fde[12:17]+fde[21:], table)


def root(image):
    funcs = [s for s in image.elf.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC']
    fn, = [s for s in funcs if '6l1_map18L1Map' in s.name and '6remove17' in s.name]
    return fn, {s['st_value']: s for s in funcs}


def run(n, folder):
    control = m.Image(folder/'current')
    old, _ = root(control)
    size, at = old['st_size'], old['st_value']
    require(size == 958 and any(f['start']==at and f['end']==at+size for f in control.fdes),
            'baseline extent')
    l = m.Image(folder/'wide')
    fn, functions = root(l)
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
            require(length == 276 and span == OPEN[x] and 'drop_in_place' in symbol.name, 'drop gap')
            gaps.append(dict(start=x, linked=y, symbol=symbol.name, target_hash=digest(a),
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
            elif u in SLOTS:
                addr, role = SLOTS[u]
                require(kind==9 and add==-4 and role in s.name and n.relative[u]==addr
                        and l.relative[v]==s['st_value'], 'local GOT')
                row.update(target_fn=addr, linked_fn=l.relative[v])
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
    require(seen.keys()==MATCH.keys()|OPEN.keys() and len(constants)==22, 'closure')
    rows[0]['source_offset'] = 0
    return dict(target_sha256=trees.SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                baseline=dict(length=size, linked=at, compiled_hex=control.read(at,size).hex()),
                records=rows[:1], dependencies=rows[1:], unmatched=gaps, constants=constants)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 5
            and r['start']==START and r['end']==START+581 and r['source_body_sha256']==bodies_sha,
            'round removal')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '2dccdf0', component='foundation', target='node115',
        label='L1Map::remove for a 272-byte global vote round (0x2dccdf0)',
        start=START, end=START+581, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=581, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked FDEs, STT_FUNC and five checked .rela.text fields',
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
    caller = 0x28abef0
    code = n.read(caller,1433)
    require(n.index[caller]['end']==caller+1433 and (0x26, START, 'call') in m.references(code,caller),
            'tracker removal xref')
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
