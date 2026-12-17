"""Mode four from the group-zero account through the group-one price."""
import pathlib,runpy,struct
here=pathlib.Path(__file__).resolve().parent
z=runpy.run_path(str(here.parent/"position-zero-adjustment/replay.py"))
h=z["h"]
pack=struct.pack_into
L=1<<63

def inspect():
    frames=[
        (0x447c3b0,0x447c612,"047ecd587b1ed2a55bc0dd8cbf3c88b649d98658280ef97ddef7afb054359eb4",0x447c41f),
        (0x3beb980,0x3bebd62,"dc0fa79ea0f26ce952051901ca3051f87e43242681eaaaf550c585d2c6eaf7ad",0x3bebbaf),
        (0x448b800,0x448b967,"28e48e2f74911cafdf7b586d07be0f397e428608f6283d6185fa112472f33b1d",0x448b873),
        (0x37c5ba0,0x37c5dc4,"a8f804b3b9d3327e1aaf492c36d4462e709ef802ad47ad9bf58dbb921ff3207e",0x37c5d75)]
    h.inspect_target(frames)
    lines=h.run("readelf","-wf",h.target).splitlines()
    for a,b,*_ in frames:
        print(next(l for l in lines if f"pc={a:016x}..{b:016x}" in l))
    lines=h.run("readelf","-rW",h.target).splitlines()
    for slot,dest in [(0x64e6d20,"3beb980"),(0x64e95d8,"448b800")]:
        line,=[l for l in lines if l.startswith(f"{slot:016x} ")]
        assert line.split()[-2:]==["R_X86_64_RELATIVE",dest]
        print(line)
    base=0x7cf4cc
    table=z["raw"][base:base+20]
    targets=[base+x for x in struct.unpack("<5i",table)]
    print(hex(base),table.hex(),list(map(hex,targets)))
    assert targets[4]==0x448b868 and targets[2]==0x448b890

def value(rows,balance,cap,marks):
    fees=0
    for mode,index,quantity,divisor in rows:
        if mode: continue
        if index>=len(marks): return "MarkIndex"
        product=marks[index]*quantity
        if marks[index]<0 or not -L<=product<L: return "MarkOrProduct"
        if not divisor or not cap: return "ZeroDivisor"
        fees+=max(abs(product)//cap,abs(product)//divisor)
        balance=max(-L,min(L-1,balance+product))
    if fees>=L: return "RequirementOverflow"
    return max(0,balance-fees-10100)

def case(rows,balance=100000,cap=7,marks=(1,23),head=6,tree=False):
    extra=value(rows,balance,cap,marks)
    a,g,d,w=z["fixture"](balance,10000,extra if isinstance(extra,int) else 0)
    d[16000+0x509]=cap
    pack("<QQ",d,16336,21500,len(marks))
    for i,m in enumerate(marks): pack("<q",d,21532+96*i,m)
    def saved(i,key,pos):
        mode,index,quantity,divisor=rows[i]
        pack("<Q",d,key,(i+1)*10000+index)
        pack("<IIqq",d,pos,mode,divisor,L-1,quantity)
        pack("<I",d,pos+56,0xffffffff)
    if tree:
        assert len(rows)==7
        pack("<4Q",d,20000,L,22000,1,7)
        pack("<2Q",d,22808,23000,24000)
        for ptr,edge,indices in [(22000,0,[3]),(23000,0,[0,1,2]),(24000,1,[4,5,6])]:
            pack("<Q",d,ptr+704,0 if ptr==22000 else 22000)
            pack("<HH",d,ptr+800,edge,len(indices))
            for j,i in enumerate(indices): saved(i,ptr+712+8*j,ptr+64*j)
    else:
        pack("<4Q",d,20000,7,22000,head,len(rows))
        for i in range(len(rows)):
            key=22000+72*((head+i)%7)
            saved(i,key,key+8)
    return a,g,d,w if isinstance(extra,int) else extra

def cases():
    for cap in [7,1,2,4,127,128,255,0]:
        for div in [11,0,1,2,7,255,256,2**32-1]:
            for q in [100001,-9876,0,2**32-1,2**32,2**32+1,-L,L-1]:
                yield case([(0,0,q,div)],cap=cap)
    rows=[(0,1,1100,8),(1,9999,-L,0),(0,0,-12345,2),(0,1,9987,3),
          (256,9999,1,0),(0,0,34567,256),(0,0,-44321,11)]
    for i in range(7):
        ordered=rows[i:]+rows[:i]
        for cap in [2,5,127,255]:
            for head in range(7):
                yield case(ordered,cap=cap,head=head)
            yield case(ordered,cap=cap,tree=True)
        for n in range(1,8): yield case(ordered[:n],head=i)
    for m in [-1,0,1,2,L-1]:
        for q in [-L,-1,0,1,L-1]:
            yield case([(0,0,q,3)],marks=(m,))
    for count in range(1,8):
        yield case([(0,0,-L,2)]*count)
        yield case([(0,0,-L,1)]*(count-1)+[(0,2,1,2)])
    for off,v,stop in [(23704,1,"CrossTree"),(22808,0,"CrossTree"),(20024,8,"CrossTree"),
                       (20016,64,"CrossTree"),(16336,25001,"ContextSnapshot")]:
        a,g,d,_=case(rows,tree=True)
        pack("<Q",d,off,v)
        yield a,g,d,stop

    # Saturate at the first product, then cancel to a visible price.
    for k in range(16):
        pos=(0,0,200000+k,2)
        neg=(0,0,-((L-1)*2//3-400000+k),2)
        skip=(1,9999,0,0)
        for left,right in [(pos,neg),(neg,pos)]:
            rows=[skip,skip,skip,left,right,skip,skip]
            for tree in [False,True]:
                yield case(rows,balance=L-1,tree=tree)
    # Keep both indexes intact while populating the second account row.
    for a,g,d,w in list(z["cases"]())[-96::3]:
        pack("<4Q",d,20152,2,21800,1,2)
        pack("<QIIqq",d,21872,10000,0,11,0,35000)
        pack("<QIIqq",d,21800,20000,0,2,0,-4000)
        pack("<QQ",d,16336,21500,1)
        pack("<q",d,21532,1)
        d[16000+0x509]=7
        yield a,g,d,z["fixture"](0,0,101011+30000-6000)[-1]

def regressions():
    # Re-evaluate previously deferred cases with their original bytes.
    for a,g,d,w in z["cases"]():
        yield a,g,d,"ContextSnapshot" if w=="GroupModeTwo" else w
    prev=z["ring"]["prev"]
    expected=z["ring"]["fixture"](0,0)[-1]
    for packet in [prev,prev["flags"]]:
        for a,g,d,w in packet["cases"]():
            if w=="GroupModeTwo":
                assert not any(d[16000:17296]) and not any(d[9000:9080])
                w=expected
            yield a,g,d,w

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
    h.compare(list(regressions()))
