"""Cross margin through position price, with synthetic callback word."""
import itertools
import pathlib
import runpy
import struct

here=pathlib.Path(__file__).resolve().parent
base=runpy.run_path(str(here.parent/"position-isolated/replay.py"))
h=base["h"]
h.here=here
pack=struct.pack_into
limit=1<<63

def inspect():
    base["inspect"]()
    a,b=0x3beb980,0x3bebd62
    h.inspect_target([(a,b,"dc0fa79ea0f26ce952051901ca3051f87e43242681eaaaf550c585d2c6eaf7ad",0x3bebb18)])
    line,=[l for l in h.run("readelf","-wf",h.target).splitlines() if f"pc={a:016x}..{b:016x}" in l]
    print(line)

def clamp(n):
    return min(limit-1,max(-limit,n))

def expected(balance,extra,products):
    total=balance
    deduction=0
    for product,divisor in products:
        total=clamp(total+product)
        deduction+=abs(product)//divisor
    if deduction>=limit: return "RequirementOverflow"
    available=clamp(total-deduction)
    return base["expected"](clamp(available+extra)).replace("2000011","666666")

def case(head,balance,extra,rows,fault=""):
    asset,guard,data,_=base["case"]("ring",1,1,0)
    data[:4]=bytes(4)
    pack("<q",data,160,extra)
    pack("<q",data,8704+72,balance)
    pack("<4Q",data,8704,7,10000,head,len(rows))
    pack("<q",data,9300+32,1)
    products=[]
    for i,(mode,idx,size,tier) in enumerate(rows):
        offset=10000+72*((head+i)%7)
        pack("<QIIqq",data,offset,10000*(i+1)+idx,mode,0,limit-1,size)
        pack("<I",data,offset+64,tier)
        if not mode:
            products.append((size*(2000000 if idx else 1),4 if tier==50 else 8))
    want=expected(balance,extra,products)
    if fault=="guard": guard,want=1,"AccountInitialization"
    if fault=="default":
        data[7808]=0
        data[9000:9080]=data[8704:8784]
    if fault=="sign":
        pack("<q",data,9332,-1)
        want="MarkOrProduct"
    if fault=="count":
        data[8728]=8
        want="ContextSnapshot"
    if fault=="null":
        pack("<QQ",data,8704,limit,0)
        want=expected(balance,extra,[])
    if fault=="tree":
        pack("<Q",data,8704,limit)
        want="CrossTree"
    if fault=="index": want="MarkIndex"
    if fault=="product": want="MarkOrProduct"
    return asset,guard,data,want

def cases():
    rows=[(0,0,345679,50),(1,9999,limit-1,0),(0,1,-2,51),
          (256,9999,-1,0),(0,0,-1234567,51),(0,1,1,50)]
    for head,balance,extra,n in itertools.product(range(7),[-limit,-765432,0,limit-1],
                                                  [-limit,-300000,0,limit-1],range(7)):
        yield case(head,balance,extra,rows[:n])
    for head in range(7):
        for fault in ["guard","default","sign","count","null","tree"]:
            yield case(head,-300000,45000,rows,fault)
        yield case(head,0,0,[(0,2,1,50)],"index")
        yield case(head,0,0,[(0,1,limit-1,50)],"product")
        for n in [3,4,5,6]:
            yield case(head,0,0,[(0,0,-limit,50)]*n)
        yield case(head,0,0,[(0,0,-limit,50)]*5+[(0,2,1,50)],"index")
    # Account lookup and cross accumulation together.
    indexed=runpy.run_path(str(here.parent/"position-accounts/replay.py"))
    h.here=here
    for asset,guard,data,_ in itertools.islice(indexed["cases"](),0,768,12):
        data[:4]=bytes(4)
        pack("<q",data,14072,-500000)
        pack("<4Q",data,14000,2,10000,1,1)
        pack("<QIIqq",data,10072,10001,0,0,123,-3)
        pack("<I",data,10136,51)
        yield asset,guard,data,expected(-500000,0,[(-6000000,8)])

if __name__=="__main__":
    inspect()
    h.compare(list(cases()))
