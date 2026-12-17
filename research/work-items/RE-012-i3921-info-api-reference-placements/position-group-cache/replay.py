"""Synthetic group cache hits feeding the full saved-position calculation."""
import pathlib, runpy, struct
here=pathlib.Path(__file__).resolve().parent
ring=runpy.run_path(str(here.parent/"position-cross-ring/replay.py"))
h=ring["h"]
h.here=here
pack=struct.pack_into
L=1<<63

def inspect():
    frames=[
      (0x2db67b0,0x2db6b93,"98d73b705ffc242b8ffdc7d36631be5ccac8f2509a805b11f5741fa4c4649ef4",0x2db67df),
      (0x24226c0,0x24227d7,"bf98d575499166c3f2f1abe262923f354c53d78e370eabc5521a8dda9a3fa3c4",0x24226e9),
      (0x24c5280,0x24c53a1,"efd8647ce29441653c58a451d7fa514e7242a05e47f8c18e3c8b451d6c96a541",0x24c52b6)]
    h.inspect_target(frames+[(0x2c7fd80,0x2c80041,"1f49654c06faef40aaed24aff01e931883c4445c5ec61bdf62344b70a3336569",0x2c80023)])
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        line,=[l for l in lines if f"pc={a:016x}..{b:016x}" in l]
        print(line)

def snapshot(group,extra):
    _,g,data,want=ring["case"](6,-123456,extra,[(0,1,-3,51),(1,9999,1,50),(0,0,88888,50)])
    pack("<q",data,160,99999999) # poison old external word
    pack("<Q",data,72,14000)
    pack("<QQ",data,256+0x1338,16000,group+1)
    ctx=16000+1296*group
    data.extend(bytes(ctx+1296-len(data)))
    data[ctx:ctx+1296]=data[7696:8992]
    pack("<Q",data,ctx+80,group)
    return group*10000+1,g,data,want

def cases():
    for n in [1,3,7,8]:
        for head in range(8):
            keys=[0,1,3,4,5,6,8,9][:n]
            for group in range(11):
                amounts={k:-500000+k*123451-head*3201 for k in keys}
                a,g,d,w=snapshot(group,amounts.get(group,0))
                pack("<4Q",d,14000,8,14104,head,n)
                for i,k in enumerate(keys):
                    pack("<Qq",d,14104+16*((head+i)%8),k,amounts[k])
                yield a,g,d,w if group in keys else "GroupCacheMiss"
    for group in range(34):
        for base in [-L,-1000000,0,L-40]:
            a,g,d,w=snapshot(group,base+group)
            pack("<4Q",d,14000,L,14200,1,32)
            def node(addr,keys):
                pack("<H",d,addr+186,len(keys))
                for i,k in enumerate(keys):
                    pack("<Q",d,addr+8+8*i,k)
                    pack("<q",d,addr+96+8*i,base+k)
            node(14200,[10,21])
            for i in range(3):
                addr=14504+304*i
                pack("<Q",d,14200+192+8*i,addr)
                node(addr,range(11*i,11*i+10))
            yield a,g,d,w if group<32 else "GroupCacheMiss"
            if group==1:
                for off,val,stop in [(14024,31,"GroupCacheConversion"),(14016,64,"ContextSnapshot"),
                                    (14386,12,"ContextSnapshot"),(14392,0,"ContextSnapshot"),
                                    (256+0x1340,1,"GroupIndex")]:
                    bad=d.copy()
                    pack("<Q",bad,off,val)
                    yield a,g,bad,stop
    for fields,stop in [((0,0,0,0),"GroupCacheMiss"),((2,14104,2,1),"ContextSnapshot"),
                        ((1,14104,0,2),"ContextSnapshot"),((1,999999,0,1),"ContextSnapshot")]:
        a,g,d,_=snapshot(1,0)
        pack("<4Q",d,14000,*fields)
        yield a,g,d.copy(),stop
        pack("<Q",d,16,0)
        yield a,g,d,"flat"
    # Full tree account with a wrapped group cache, isolated from account memory.
    tree=runpy.run_path(str(here.parent/"position-cross-tree/replay.py"))
    h.here=here
    for i,(a,g,d,w) in enumerate(tree["cases"]()):
        if w=="CrossTree" or i%3: continue
        cache=len(d)
        pack("<Q",d,72,cache)
        d.extend(struct.pack("<4Q",2,cache+32,1,2))
        d.extend(struct.pack("<QqQq",1,-321,0,555555))
        pack("<q",d,160,99999999)
        yield a,g,d,w
    for i in range(6):
        yield ring["base"]["case"]("ring",i,1,0)

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
