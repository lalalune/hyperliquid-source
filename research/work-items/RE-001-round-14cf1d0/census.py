"""RE-001 #3914. Shared second-stage quorum predicate."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-agent-edges-3900d60'))
from edges import SLOTS, compare, data, digest, m, require, trees

WINDOW_PREFIX = 'node115-i3914-round-rule-'
START = 0x14cf1d0
SIZE = 1302
SLOT = 0x64e0160
WRAPPERS = {0x1680c10, 0x1681da0}


def symbol(image):
    sym, = [s for s in image.elf.get_section_by_name('.symtab').iter_symbols()
            if s.name == 'quorum' and s['st_info']['type']=='STT_FUNC']
    start = sym['st_value']
    require(sym['st_size']==SIZE and any(f['start']==start and f['end']==start+SIZE
                                         for f in image.fdes), 'probe extent')
    return start


def run(n, folder):
    image = m.Image(folder/'probe')
    syms = image.elf.get_section_by_name('.symtab')
    funcs = {s['st_value']:s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC'}
    personality, = [a for a,s in funcs.items() if s.name=='rust_eh_personality']
    rels = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    work = {START:symbol(image)}
    rows = []
    for x in [START, *sorted(WRAPPERS)]:
        y = work[x]
        length = SIZE if x==START else 25
        table = 11 if x==START else 0
        require(funcs[y]['st_size']==length, 'symbol length')
        target, left = trees.unwind(n,x,length,table,0x5cad7b0)
        linked, right = trees.unwind(image,y,length,table,personality)
        pad = len(right[1])-len(left[1])
        require(left[0]==right[0] and left[2:]==right[2:] and pad in (-4,0,4)
                and left[1]+bytes(max(0,pad))==right[1]+bytes(max(0,-pad)), 'unwind')
        a,b = n.read(x,length),image.read(y,length)
        fields = []
        inventory = sorted((r for r in rels if y<=r['r_offset']<y+length),
                           key=lambda r:r['r_offset'])
        for (i,u,op),(j,v,verb),r in zip(m.references(a,x),m.references(b,y),inventory,strict=True):
            require(i==j==r['r_offset']-y and op==verb, 'alignment')
            s = syms.get_symbol(r['r_info_sym'])
            kind, add = r['r_info_type'],r['r_addend']
            field = dict(offset=i,width=4,target=u,linked=v,type=kind,symbol=s.name,
                         base=s['st_value'],addend=add)
            if op=='lea':
                require(kind==2 and s['st_value']+add+4==v, 'PC32')
                field['data'] = data(n,image,u,v)
            else:
                require(op=='call' and kind==9 and add==-4, 'GOTPCREL')
                if u==0x64dfb50:
                    require(s.name=='memcmp' and i==0x295, 'order')
                    for elf,slot in ((n,u),(image,v)):
                        trees.filt.imported(elf,slot,'memcmp')
                else:
                    f,tag = SLOTS[u]
                    g = image.relative[v]
                    require(n.relative[u]==f and s['st_value']==g and tag in s.name, 'panic slot')
                    field.update(target_fn=f,linked_fn=g)
                    if f in WRAPPERS:
                        require(work.setdefault(f,g)==g, 'split wrapper')
            fields.append(field)
        result = compare(b,a,fields)
        require(result['relocation_qualified'], 'code')
        for k in range(len(fields)):
            require(not compare(b,a,fields[:k]+fields[k+1:])['relocation_qualified'], 'omission')
        rows.append(dict(start=x,end=x+length,linked=y,symbol=funcs[y].name,
                         compiled_hex=b.hex(),target_hash=digest(a),source_body_sha256=digest(b),
                         target_frame=target,source_frame=linked,relocations=fields,
                         comparison=result,rejected=trees.controls(a,b,x,y,fields)))
    rows[0]['source_offset'] = 0
    control = m.Image(folder/'borrowed')
    at = symbol(control)
    other = control.read(at,SIZE)
    first, *_ = m.references(other,at)
    require(first[0]==0x293 and first[2]=='call', 'borrowed comparison')
    trees.filt.imported(control,first[1],'memcmp')
    masked = {i for field in rows[0]['relocations']
              for i in range(field['offset'],field['offset']+4)}
    diffs = [i for i,(a,b) in enumerate(zip(n.read(START,SIZE),other))
             if a!=b and i not in masked]
    require(diffs and 13 in diffs, 'borrowed stack allocation')
    return dict(target_sha256=trees.SHA,text_sha256=digest(image.elf.get_section_by_name('.text').data()),
                records=rows[:1],dependencies=rows[1:],
                borrowed=dict(start=at,compiled_hex=other.hex(),outside_target_fields=diffs))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start']==START and row['end']==START+SIZE and len(row['relocations'])==7
            and row['comparison']['relocation_qualified'] and row['source_body_sha256']==bodies_sha,
            'quorum record')
    base = HERE.relative_to(ROOT).as_posix()
    binary,evidence = base+'/bodies.bin',base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'14cf1d0',component='l1-shared',target='node115',
                  label='Vote quorum via threshold on 20-byte key intersection (0x14cf1d0)',
                  start=START,end=START+SIZE,target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='Independent Rust 1.95.0 ThinLTO probe',
                  boundary_basis='Complete node and linked FDEs, STT_FUNC and seven checked .rela.text fields',
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={binary:bodies_sha,evidence:census_sha})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build',type=Path)
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    n = m.Image(ROOT/'artifacts/node/115/hl-node')
    require(digest(n.data)==trees.SHA and n.relative[SLOT]==START, 'target rule')
    index = {r['start']:r['end'] for r in n.fdes}
    for x,length,collector,i,j in [(0x28a9b70,561,0x22bc500,0x1d7,0x1e6),
                                   (0x5373ab0,900,0x5348cf0,0x2c3,0x2d2)]:
        require(index[x]==x+length and
                [(off,u) for off,u,op in m.references(n.read(x,length),x)
                 if op=='call' and u in (collector,SLOT)]==[(i,collector),(j,SLOT)], 'quorum xrefs')
    doc = run(n,args.build/'first')
    require(doc==run(n,args.build/'second'), 'repeat')
    body = bytes.fromhex(doc['records'][0]['compiled_hex'])
    for name,blob in [('bodies.bin',body),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,'replay')
    print('node115',trees.SHA,'two links',doc['text_sha256'], flush=True)
    print('borrowed',SIZE,'bytes',len(doc['borrowed']['outside_target_fields']),'differences outside target fields', flush=True)
    for r in doc['records']+doc['dependencies']:
        q = r['comparison']
        print(hex(r['start']),hex(r['linked']),q['raw_equal_bytes'],'raw of',q['bytes'],
              q['non_relocation_bytes'],'outside',len(r['relocations']),'fields',
              r['rejected'],'mutations rejected', flush=True)
        for f in r['relocations']:
            print(hex(f['offset']),f['type'],hex(f['target']),hex(f['linked']),f.get('data',f['symbol']), flush=True)


if __name__=='__main__':
    main()
