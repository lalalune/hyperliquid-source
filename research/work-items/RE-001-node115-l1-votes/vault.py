"""Compare two buffered VaultRelationship seeds and reconcile the typed owner ledger."""
import csv
import io
import json
import subprocess
from collections import Counter
from tempfile import TemporaryDirectory

from closure import REV, inv
from votes import HERE, ROOT, own, check, sha, save, extract, compare, dest, ELFFile, cfi
from pair.verify import function, refs, section, data

# Root, map, sequence, stream seed, buffered seed, unit reader, parent reader, vtable and method.
COPIES = [
    (0x1ed3f10,0x2863220,0x2863eb0,0x2867730,0x2867660,0x1fcfa30,0x1fe6bc0,0x643bb38,0x292d690),
    (0x40737f0,0x4443c50,0x4445600,0x4447c70,0x4447ba0,0x395ce10,0x3965b80,0x6488ca0,0x44dcc10),
]


def build(folder, label):
    path = folder/(label+'.o')
    src = (HERE/'seed.rs').read_text()
    if label=='negative':
        src = src.replace('"Child"', '"child"')
    file = folder/'seed.rs'
    file.write_text(src)
    subprocess.run(['rustc','+1.95.0','-O','--edition=2021','--emit=obj','-C','overflow-checks=yes',
                    '--crate-name','trial',file,'-o',path],check=True)
    return ELFFile(io.BytesIO(path.read_bytes()))


def inspect(obj, im, fdes, copy):
    _,_,_,_,a,unit,parent,_,_ = copy
    sym = function(obj,'5trial4seed17')
    body,rel = extract(obj,sym)
    target = im.data[im.offset(a):im.offset(a)+199]
    check(len(body)==199 and fdes[a]['end']==a+199,'seed extent')
    stats = compare(body,target,rel)
    check(stats['relocation_qualified'] and stats['non_relocation_bytes']==171,'text')
    expected = [(29,b'VaultRelationship'),(49,b'Child'),(74,unit),(100,b'VaultRelationship'),
                (120,b'Normal'),(145,unit),(184,parent)]
    vector,failed = [],[]
    for r,(_,s),(i,v) in zip(rel,refs(obj,section(obj,sym)),expected,strict=True):
        to = dest(target,a,i)
        check(r['offset']==i and r['addend']==-4 and body[i:i+4]==bytes(4),r)
        if isinstance(v,bytes):
            literal = data(obj,s)
            check(r['type']==2 and im.within(to,'.rodata') and
                  im.data[im.offset(to):im.offset(to)+len(v)]==v,r)
            if literal!=v:
                failed.append(i)
        else:
            check(to==v and to in fdes and r['type']==4 and
                  ('4unit17' if to==unit else '6parent17') in r['symbol'] and
                  body[i-1]==(232 if to==unit else 233),r)
        vector.append(hex(to))
    return dict(start=hex(a),target_hex=target.hex(),source_hex=body.hex(),symbol=sym.name,
                relocations=rel,destinations=vector,literal_failures=failed,
                cfi=cfi(obj,sym,im,fdes[a]),**stats)


def reconcile(im, ranges, rows):
    ends = dict(ranges)
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    inv.BASE = REV
    reg = inv.catalogue(im,ends)[0]
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    src = 'research/work-items/RE-001-i3925-vaults-owner-ledger/ledger.tsv'
    raw = subprocess.check_output(['git','show',REV+':'+src],cwd=ROOT)
    ledger = {int(r['start'],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter='\t')}
    typed = {a for a,r in ledger.items() if r['class'] in ('body','derive','decoder')}
    for a,r in ledger.items():
        check(ends[a]==int(r['end'],16),r)
    base = {a for a,(c,_,_) in reg.items() if c=='vaults'}|{0x366a620}
    check((len(base),len(typed),len(base&typed))==(249,197,165),'scope')
    # Name evidence for three vtable methods absent from the earlier ledger.
    methods = []
    for caller,table,a in [(0x1ed3f10,0x64256d0,0x292dd30),(0x40737f0,0x6480b80,0x44dc290),
                           (0x4d62e90,0x649ad18,0x4d9c2d0)]:
        check(a in base and a not in ledger and ends[a]==a+25,'formatter boundary')
        check(im.relative[table+24]==a and (a,f'V{table:x}+18') in edges[caller],hex(caller))
        text = im.data[im.offset(a):im.offset(a)+25]
        at = dest(text,a,14)
        literal = im.data[im.offset(at):im.offset(at)+40]
        check(text[:14].hex()=='488b3e488b4608488b4018488d35' and text[18:].hex()=='ba28000000ffe0'
              and literal==b'adjacently tagged enum VaultRelationship','formatter literal')
        methods.append(dict(caller=hex(caller),slot=hex(table+24),start=hex(a),
                            body=text.hex(),literal=literal.decode(),address=hex(at)))
    print('formatter methods',[(m['start'],m['slot']) for m in methods])
    results = []
    with TemporaryDirectory(dir=ROOT/'work') as tmp:
        from pathlib import Path
        objs = [build(Path(tmp),b) for b in ('first','second','negative')]
        for copy in COPIES:
            root,mapping,seq,stream,a,unit,parent,table,method = copy
            check(inc[mapping]=={(root,'B')} and inc[a]=={(mapping,'B')} and
                  inc[stream]=={(mapping,'B'),(seq,'B')} and (seq,'B') in edges[root],copy)
            check(edges[a]=={(unit,'B'),(parent,'B')} and not slots[a],hex(a))
            check((method,f'V{table:x}+18') in edges[stream] and im.relative[table+24]==method,'vtable')
            check({mapping,seq,stream,a}<=typed and a not in base,'owner')
            first,second,negative = [inspect(obj,im,fdes,copy) for obj in objs]
            check(first==second and not first['literal_failures'] and negative['literal_failures']==[49],
                  'lowercase control')
            first.update(chain=[[hex(v),hex(ends[v]),reg.get(v)] for v in copy[:7]+copy[8:]],
                         table=hex(table),control_failures=negative['literal_failures'])
            results.append(first)
            print(hex(a),first['raw_equal_bytes'],first['equal_non_relocation_bytes'],first['destinations'])
    check(results[0]['source_hex']==results[1]['source_hex'] and
          all(x!=y for x,y in zip(*(r['destinations'] for r in results),strict=True)),'placement')
    save('seeds.json',(json.dumps(dict(target=own.SHA,ledger_sha256=sha(raw),methods=methods,records=results),indent=2, sort_keys=True)+'\n').encode())
    proposal = typed | {int(m['start'],16) for m in methods}
    count = Counter(reg[a][1] if a in reg else 'open' for a in proposal)
    check(count=={'raw':67,'reloc':110,'open':23},count)
    print('owner proposal',len(proposal),sorted(count.items()))
    lines = ['start\tend\tscope\tclass\tledger_owner\tallocation\tcomparison\tproposed\txref\tlocations\tdata_slots']
    stats = Counter()
    for a in sorted(base|typed):
        c,status,_ = reg.get(a,('-','open',False))
        r = ledger.get(a,{})
        scope = 'both' if a in base&typed else 'typed' if a in typed else 'allocation'
        stats[scope,status] += 1
        refs = sorted(f'{direction}{b:x}:{tag}' for direction,g in [('from',inc),('to',edges)] for b,tag in g[a] if a!=b)
        lines.append('\t'.join([hex(a),hex(ends[a]),scope,r.get('class','-'),r.get('owner','-'),
            c,status,'yes' if a in proposal else 'no',refs[0] if refs else '-',inv.join(f'{k}:{p:x}' for k,p in loc[a]),inv.join(map(hex,slots[a]))]))
    print(sorted(stats.items()))
    save('vaults.tsv', ('\n'.join(lines)+'\n').encode())


if __name__=='__main__':
    print(own.SHA,REV)
    reconcile(*own.graph(2))
