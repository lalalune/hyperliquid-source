"""RE-001 #3914. Rebuild the 32-byte vector from the identifier quorum path."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-agent-edges-3900d60'))
from edges import IMPORTS, SLOTS, compare, data, digest, m, require, trees

WINDOW_PREFIX = "node115-i3914-round-vector-"
START = 0x5b7d220
MATCH = {
    START: (784, 'SpecFromIterNested'),
    0x513ba50: (545, '4step17'),
    0x5963a10: (142, 'do_reserve_and_handle'),
    0x5963650: (233, 'finish_grow'),
}


def unwind(image, va, size, personality):
    length = {784: 18, 545: 11}.get(size, 0)
    return trees.unwind(image, va, size, length, personality)


def root(image):
    funcs = [s for s in image.elf.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC']
    key, = [s for s in funcs if 'SpecFromIterNested' in s.name and '9from_iter17' in s.name]
    return key, {s['st_value']:s for s in funcs}


def run(n, folder):
    control = m.Image(folder/'control')
    old, _ = root(control)
    size, at = old['st_size'], old['st_value']
    require(size==800 and any(f['start']==at and f['end']==at+size for f in control.fdes),
            'two-unit control')
    l = m.Image(folder/'probe')
    keys, functions = root(l)
    caller, = [s for s in functions.values() if '7project17' in s.name]
    start = caller['st_value']
    require(caller['st_size']==226 and
            [(i,u) for i,u,op in m.references(l.read(start,226),start)
             if op=='call']==[(0xd5,keys['st_value'])], 'project call')
    personality, = [v for v,s in functions.items() if s.name == 'rust_eh_personality']
    syms = l.elf.get_section_by_name('.symtab')
    rels = list(l.elf.get_section_by_name('.rela.text').iter_relocations())
    index = {r['start']: r for r in l.fdes}
    work = [(START, keys['st_value'])]
    seen, rows, constants = {}, [], {}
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
                if u in MATCH:
                    require(kind==4 and op=='call', 'direct branch')
                    if s['st_info']['type']=='STT_SECTION':
                        require(l.elf.get_section(s['st_shndx']).name=='.text','section')
                    else:
                        require(add==-4 and s.name==functions[v].name, 'call symbol')
                    work.append((u,v))
                else:
                    require(kind==2 and op=='lea', 'data reference')
                    require(u in (0x64a3718,0x64a2068), 'unexpected data')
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
    require(seen.keys()==MATCH.keys() and len(constants)==2, 'closure')
    rows[0]['source_offset'] = 0
    return dict(target_sha256=trees.SHA, text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                baseline=dict(length=size, linked=at, compiled_hex=control.read(at,size).hex()),
                records=rows[:1], dependencies=rows[1:], unmatched=[], constants=constants)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r['comparison']['relocation_qualified'] and len(r['relocations']) == 8
            and r['start']==START and r['end']==START+784 and r['source_body_sha256']==bodies_sha,
            'selected vector')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base + '/bodies.bin', base + '/census.json'
    window = dict(
        id=WINDOW_PREFIX + '5b7d220', component='l1-shared', dependency='rust-alloc', target='node115',
        label='Vec of 32-byte identifier quorum keys (0x5b7d220)',
        start=START, end=START+784, target_body_sha256=r['target_hash'],
        source=dict(path=binary, encoding='binary', offset=0, length=784, body_sha256=bodies_sha),
        source_kind='Independent Rust 1.95.0 ThinLTO probe',
        boundary_basis='Complete #115 and linked FDEs, STT_FUNC and eight checked .rela.text fields',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha, evidence:census_sha})


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    n = m.Image(ROOT/'artifacts/node/115/hl-node')
    require(digest(n.data)==trees.SHA, 'target')
    n.index = {f['start']:f for f in n.fdes}
    caller = 0x5373ab0
    require(n.index[caller]['end']==caller+900 and
            [(i,u) for i,u,op in m.references(n.read(caller,900),caller)
             if u in (START,0x5348cf0,0x36c7f70,0x4d079a0)] ==
            [(0xdc,START),(0x17c,0x4d079a0),(0x1d9,0x36c7f70),(0x2c3,0x5348cf0)],
            'quorum xrefs')
    body = n.read(START, 784)
    require(body[0x25c:0x267]==bytes.fromhex('b90100000041b820000000')
            and m.dest(body, START, 0x26e)==0x5963a10, 'reserve layout')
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


if __name__ == '__main__':
    main()
