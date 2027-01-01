"""Recover both Oid paths and test every direct caller of the capacity helper."""
import csv
from collections import Counter,defaultdict
from pairs import CASES,ROOT,HERE,own,check,sha,capstone,save,json,sys

sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
import inventory as inv

BASE = 'c1a84046ffbed5817e74263c8485f2e4b250b5a0'
CAP = 0x4efeeb0
BOOK = {0x5901dd0,0x5905cf0,0x5909b30,0x590da50}
HELD = {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
        0x54ee070,0x54ee690,0x53cad70,0x53cb060}


def main():
    im,fdes,rows = own.graph(2)
    check(sha(im.data)==own.SHA,'target')
    ends = dict(fdes)
    inv.BASE = BASE
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    maps = inv.mapped(ends)
    print(own.SHA,BASE,digest,len(fdes),len(skipped))
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def body(a):
        i = im.offset(a)
        return im.data[i:i+ends[a]-a]
    def calls(a):
        return {pc:int(op,16) for pc,n,m,op in md.disasm_lite(body(a),a)
                if m=='call' and op.startswith('0x')}
    def site(a,v):
        pc, = [pc for pc,b in calls(a).items() if b==v]
        check(body(a)[pc-a]==232 and (v,'B') in edges[a],hex(a))
        return hex(pc)
    doc = json.loads((HERE/'census.json').read_bytes())
    for a,(ty,root,seq,copied,*_) in CASES.items():
        extra = BOOK if ty=='BookOrderKey' else set()
        check(inc[a]=={(x,'B') for x in extra|{seq,copied}} and not slots[a],hex(a))
        check(all(reg[x][2] for x,k in edges[a]),hex(a))
        parents = {0x49c4280,0x4ad3210} if extra else {0x489fc10}
        check(inc[root]=={(x,'B') for x in parents} and not slots[root],hex(root))
        for src in sorted(parents|extra):
            dst = root if src in parents else a
            pcs = [hex(pc) for pc,b in calls(src).items() if b==dst]
            check(pcs,hex(src))
            print(hex(src),pcs,hex(dst),reg.get(src))
        for v in (seq,copied):
            r = doc['callers'][hex(root)]['paths'][hex(v)]
            check(r['call']==site(v,a) and int(site(root,v),16)+1==root+r['from_field'],hex(v))
            print(hex(root),site(root,v),hex(v),site(v,a),hex(a))
    families = defaultdict(list)
    for a,k in sorted(inc[CAP]):
        check(k=='B',hex(a))
        if b'duplicat' not in body(a) or b'cate key' not in body(a):
            print('outside',hex(a),hex(ends[a]),site(a,CAP),[(hex(v),k) for v,k in sorted(inc[a])])
            continue
        (root,kind), = inc[a]
        check(kind=='B' and reg[root][0]=='vendored-crates' and reg[root][2] and
              not slots[a] and not loc[a],hex(a))
        families[root].append(a)
    table = ['root\troot_end\tparent_call\tvisitor\tvisitor_end\tcapacity_call\tshared_call\tshared_destination\tdestination_end\tallocation\taction_wire_map']
    for root,vs in sorted(families.items()):
        check(len(vs)==2,hex(root))
        # The two access modes share one direct callee beyond capacity and
        # the common error/drop machinery. Do not assume the shared operation's type.
        left,right = vs
        common = set(calls(left).values()) & set(calls(right).values())
        candidates = {x for x in common if x in ends and
                      {(0x5963800,'B'),(0x5963980,'B')} <= edges[x]}
        if len(candidates)!=1:
            raise ValueError((hex(root),list(map(hex,common))))
        x, = candidates
        for a in vs:
            row = [hex(root),hex(ends[root]),site(root,a),hex(a),hex(ends[a]),site(a,CAP),
                   site(a,x),hex(x),hex(ends[x]),'packet' if x in CASES else reg.get(x,('open',))[0],
                   maps[a].get('action-wire','-')]
            table.append('\t'.join(row))
    print('capacity',len(inc[CAP]),len(families),len(table)-1,Counter(r.split('\t')[-1] for r in table[1:]))
    check((len(inc[CAP]),len(families),len(table))==(67,32,65),'boundary')
    save('families.tsv', ('\n'.join(table)+'\n').encode())
    current = {a:(c,k) for a,(c,k,_) in reg.items()}
    old = {}
    for path,want in [('settled-fields/members.tsv','a495a7514f57d5c8d60d4b954fb937495c3327549673a3fc34beaa3cb4699dce'),
                      ('quote-keys/delta.tsv','f25bd4a8d74220a921aa2cf373474bdf232171d609db3c57e606a242df65d6d5')]:
        p = inv.HERE.parent/('RE-001-node115-l1-'+path)
        check(sha(p.read_bytes())==want,path)
        with p.open() as stream:
            for r in csv.DictReader(stream,delimiter='\t'):
                a = int(r['start'],16)
                check(ends[a]==int(r['end'],16),a)
                if r['owner'] in inv.LANE:
                    old[a] = (r['owner'],r.get('comparison',r.get('result')))
    for a,(c,k) in old.items():
        current.setdefault(a,(c,k if k in ('different','extent') else 'open'))
    for a in CASES:
        check(a not in current,hex(a))
        current[a] = ('vendored-crates','reloc')
    engines = []
    for a in sorted(BOOK):
        code = body(a)
        pc = int(site(a,0x4eeed90),16)
        offset = pc-a
        ins = list(md.disasm_lite(code,a))
        check(sum(n for _,n,_,_ in ins)==len(code) and not slots[a] and
              'closure:core_book_slab' in maps[a]['orderbook'],hex(a))
        i, = [i for i,(p,n,m,op) in enumerate(ins) if p==pc]
        seq = ins[i-7:i+1]
        append = int(seq[0][3],16)
        check(append in (0x5911890,0x5911b30) and seq[0][2]=='call' and
              [m for _,_,m,_ in seq[1:]]==['mov','xor','lea','mov','mov','mov','call']
              and seq[1][3] in ('r15, rax','r12, rax') and seq[-2][3]=='rcx, rax' and
              all('ax' not in op for _,_,_,op in seq[2:-2]),hex(a))
        check(sum(c=='orderbook' for c,v in loc[a])>=3 and a not in current,hex(a))
        current[a] = ('orderbook','open')
        engines.append(dict(start=hex(a),end=hex(ends[a]),sha256=sha(code),instructions=seq,
                            hex=code[seq[0][0]-a:offset+5].hex(),
                            incoming=sorted([hex(x),k] for x,k in inc[a]),
                            data=sorted([hex(x),k] for x,k in edges[a] if k!='B'),
                            locations=sorted([c,hex(v)] for c,v in loc[a])))
    for a,b in [(0x5901dd0,0x5909b30),(0x5905cf0,0x590da50)]:
        check(len(body(a))==len(body(b)) and body(a)!=body(b) and loc[a]==loc[b] and
              inc[a].isdisjoint(inc[b]) and edges[a]!=edges[b],hex(a))
        print('twins',hex(a),hex(b),len(body(a)),sorted(hex(x) for x,k in edges[a]^edges[b]))
    save('engines.json',(json.dumps(dict(sha256=own.SHA,engines=engines),indent=2, sort_keys=True)+'\n').encode())
    roots = {a for a,(c,k) in current.items() if c in inv.LANE}
    stops = set(current)|HELD
    frontier = set()
    for c in inv.LANE:
        starts = {a for a in roots if current[a][0]==c}
        walks = [inv.walk(starts,edges,stops,m).keys()-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0]<=walks[1]<=walks[2],c)
        frontier.update(walks[2])
        print(c,len(starts),sorted(Counter(current[a][1] for a in starts).items()),*map(len,walks))
    visitors = set().union(*families.values())
    print('union',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(frontier))
    print('family overlap',len(visitors&roots),len(visitors&frontier),'engines',len(BOOK&roots))
    check(not visitors&(roots|frontier),'family boundary')
    table = ['start\tend\told_owner\told_result\towner\tresult\txref\tdata_slots\tlocations\tdecoder']
    for a in sorted(roots|old.keys()|CASES.keys()):
        before = old.get(a,('-','-'))
        after = current[a]
        if before==after:
            continue
        links = sorted((current.get(b,('-',))[0]!=after[0], k[0]=='T', f'{d}{b:x}:{k}')
                       for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
        table.append('\t'.join([hex(a),hex(ends[a]),*before,*after,'to4eeed90:B' if a in BOOK else links[0][2] if links else '-',
                              inv.join(map(hex,slots[a])),inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                              inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    save('delta.tsv', ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    main()
