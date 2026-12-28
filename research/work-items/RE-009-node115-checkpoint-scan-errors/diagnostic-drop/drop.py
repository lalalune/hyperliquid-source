"""Checkpoint error construction failure, static FDE/LSDA and reference checks."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'unwind-ownership'))
from routes import analyze, body, check, cs, hashlib, load_image, match_source, SHA256

A, B, L = 0x29e1900, 0x4e4e1f0, 0x582ae20
P, Q = 0x2a020b0, 0x4ece2a0
frame = 0x5b1f490
slots = {0x64df4a0:0x635de30, 0x64df6b8:0x1680e80,
         0x64df490:0x141e251, 0x64df4c0:0x1680cab}

def verify(r, edges, rel):
    for p, child in [(P,A),(Q,B)]:
        check(r[p+134]==(p+142,0) and edges[p+134]==0x64df490,'allocation failure')
        check(r[p+148]==(p+161,1) and edges[p+148]==child,'cleanup drop')
        check(edges[p+161]==0x64df4c0 and edges[p+156]==0x63f0a50,'double unwind')
    for site, pad, ref in [(A+119,A+127,0x64df6b8),(B+17,B+58,L),
                           (L+77,L+253,frame),(L+125,L+212,frame),(L+206,0,0x64df6b8)]:
        check(r[site]==(pad,0) and edges[site]==ref,'inner unwind')
    for site in (A+58,A+86,A+145,B+44,B+76,L+166):
        check(edges[site]==0x64df4a0,'allocator')
    check(edges[A+34]==0x2325e00,'vec drop')
    for s,v in slots.items():
        check(rel[s]==v,'slot')

def main():
    im = load_image()
    print('RE-009 #115 Linux x86-64', SHA256, cs.__version__, sys.version.split()[0])
    match_source(im,[frame,0x2325e00])
    r, edges = {}, {}
    rel = im.relative()
    for s in slots:
        print('RELA',hex(s),hex(rel[s]))
    for base,off in [(P,0x4c1e14),(Q,0x65fb84),(A,0x4bc738),(B,0x65d894),(L,0x6d84d8)]:
        routes,ins = analyze(im,base,off)
        r.update(routes)
        for a,i in ins.items():
            if 'rip' in i.op_str:
                edges[a]=a+i.size+i.disp
            elif i.mnemonic=='call':
                edges[a]=i.operands[0].imm
            print('%x %s %s %s -> %x'%(a,i.bytes.hex(),i.mnemonic,i.op_str,edges.get(a,0)))
    verify(r,edges,rel)
    for x,y in [(A+100,A+107),(L+187,L+194)]:
        pos=im.offset(edges[x])
        msg=im.blob[pos:pos+60]
        loc=im.location(edges[y],rel)
        check(msg==b'internal error: entered unreachable code: invalid Once state','panic text')
        check(loc==('library/std/src/sys/sync/once/futex.rs',91,18),'panic location')
        print(hex(edges[x]),msg,hex(edges[y]),loc)
    w, = [v for v in json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))['windows']
          if v['start']==L]
    s=w['source']
    with open(s['path'],'rb') as f:
        f.seek(s['offset'])
        built=f.read(s['length'])
    check(hashlib.sha256(built).hexdigest()==s['body_sha256'],'source')
    target=body(im,L)
    print(w['id'],s['body_sha256'],hashlib.sha256(target).hexdigest())
    refs=w['relocations']
    rows=json.loads(Path(refs['path']).read_text(encoding="utf-8"))
    for k in refs['pointer']:
        rows=rows[k]
    mask=set()
    for row in rows:
        start=row['offset']
        check(row['width']==4 and row['kind'] in (2,4),'relocation')
        mask.update(range(start,start+4))
        site=L+start-(1 if row['kind']==4 else 3)
        print('field',start,built[start:start+4].hex(),target[start:start+4].hex(),hex(edges[site]))
    check([edges[L+n] for n in (77,125,237,269)]==[frame]*4,"frame drops")
    diff={j for j,(u,v) in enumerate(zip(built,target,strict=True)) if u!=v}
    check(len(mask)==24 and len(diff)==19 and diff<=mask,'placed comparison')
    print('297/316 raw equal, 292/292 outside six fields')
    for table,keys in [(r,[P+134,Q+148,A+119,B+17,L+77,L+125]),
                       (edges,[P+148,Q+148,A+34,B+76,L+206]),(rel,list(slots))]:
        for k in keys:
            saved=table[k]
            table[k]=(0,7) if table is r else saved+1
            try:
                verify(r,edges,rel)
            except ValueError as e:
                print('rejected',hex(k),str(e))
            else:
                raise AssertionError(k)
            finally:
                table[k]=saved

if __name__=='__main__':
    main()
