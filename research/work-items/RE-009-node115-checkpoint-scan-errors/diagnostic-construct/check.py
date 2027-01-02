"""Compare the two exact checkpoint selectors' diagnostic subgraphs."""
import sys
import json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'RE-009-node115-db-shard-guards'))
from verify import Object, compare, load_image, require, sha, SHA256

roles = ['object_drop','object_ref','object_boxed','object_downcast',
         'object_drop_front','no_backtrace']

def graph(directory):
    hits=[]
    for f in sorted(Path(directory).glob('checkpoint_scan-*rcgu.o')):
        data=f.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj=Object(data)
        for sec,(label,_,_) in obj.functions.items():
            if 'anyhow5error' in label and '3msg17' in label:
                hits.append((obj,sec))
    obj,msg=hits[0]
    require(len(hits)==1,'msg ambiguity')
    def child(sec,off,tag):
        ref,=[r for n,_,_,r in obj.edges(sec) if n==off]
        require(tag in ref[0] and ref[2]==0,tag)
        return ref[1]
    ctor=child(msg,66,'9construct')
    drop=child(ctor,149,'MessageError')
    table=child(ctor,8,'anon.')
    require(len(obj.data[table])==48 and
            [(n,k,a) for n,k,a,_ in obj.edges(table)]==[(n,1,0) for n in range(0,48,8)],'vtable')
    sections=[msg,ctor,drop]+[child(table,j*8,name+'17') for j,name in enumerate(roles)]
    (_,_,_,(_,sec,pos)),=obj.edges(sections[6])
    return obj.data[sec][pos:pos+16], [(obj.functions[s],[(n,r[0].split('17h')[0]) for n,_,_,r in obj.edges(s)]) for s in sections]

def dest(data,base,n):
    return base+n+4+int.from_bytes(data[n:n+4],'little',signed=True)

def main():
    im=load_image()
    print('RE-009 Linux x86-64 #115',SHA256,sys.version.split()[0])
    def read(va,size):
        p=im.offset(va)
        return im.blob[p:p+size]
    def body(va):
        return read(va,im.exact_fde(va)[1]-va)
    def call(va,site):
        x=body(va)
        n=site-va
        require(x[n]==232,'call')
        print('selector',hex(site),x[n:n+5].hex())
        return dest(x,va,n+1)
    typeid,src=graph(sys.argv[1])
    require((typeid,src)==graph(sys.argv[2]),'two builds')
    records=[]
    tags=['msg','construct','drop']+roles
    for tag,((label,b,rels),names) in zip(tags,src,strict=True):
        print(tag,label.split('17h')[0],sha(b),b.hex(),rels,names)
    rel=im.relative()
    for slot,to in {0x64e00b8:0x5c8afb0,0x64df4a0:0x635de30,0x64df480:0x6355830,
                    0x64df490:0x141e251,0x64df4c0:0x1680cab}.items():
        require(rel[slot]==to,'GOT')
        print('GOT',hex(slot),hex(to))
    for scan,msg,ctor,drop,table in [
            (0x25d3f20,0x2a02000,0x2a020b0,0x29e1900,0x6444bb8),
            (0x59ffa30,0x4ece230,0x4ece2a0,0x4e4e1f0,0x649e478)]:
        for n in [0x14a,0x73a,0x8e3]:
            require(call(scan,scan+n)==msg,'scan xref')
        addresses=[msg,ctor,drop]+[rel[table+i] for i in range(0,48,8)]
        for j,(tag,va,((_,b,rels),names)) in enumerate(zip(tags,addresses,src,strict=True)):
            x=body(va)
            print(tag,hex(va),len(x),sha(x),x.hex())
            fields=[dict(offset=n,kind=k,addend=a,width=4) for n,k,a in rels]
            record=dict(tag=tag,start=va,end=va+len(x),target_sha256=sha(x),
                        source_sha256=sha(b),source_length=len(b),relocations=fields)
            records.append(record)
            if len(x)!=len(b):
                require(tag in ('drop','object_drop','object_drop_front'),'unexpected extent')
                print('unequal extents',len(b),len(x))
                continue
            result=compare(b,x,fields)
            record.update(result)
            print(result)
            require(result['relocation_qualified'],'unexpected mismatch')
            bad=bytearray(x)
            bad[0]^=1
            require(not compare(b,bad,fields)['relocation_qualified'],'opcode corruption')
            print('rejected opcode corruption',hex(va))
            refs=[dest(x,va,n) for n,_,_ in rels]
            print('refs',list(map(hex,refs)))
            if j<2:
                expected=([0x64e00b8,ctor,0x64df4a0,0x63f0a50] if j==0 else
                          [table,0x64df480,0x64df490,drop,0x63f0a50,0x64df4c0])
                require(refs==expected,'edge')
                for n,_,_ in rels:
                    bad=bytearray(x)
                    bad[n]^=1
                    require(compare(b,bad,fields)['relocation_qualified'] and
                            [dest(bad,va,o) for o,_,_ in rels]!=expected,'masked edge')
                    print('rejected redirected field',hex(va+n))
            if tag=='object_downcast':
                require(refs==[0x454c30] and read(refs[0],16)==typeid,'type id')
                print('type id',typeid.hex())
    require(sum(r.get('raw_equal',False) for r in records)==2 and
            sum(r.get('relocation_qualified',False) for r in records)==12,'totals')
    print(json.dumps(records,sort_keys=True,separators=(',',':')))

if __name__=='__main__':
    main()
