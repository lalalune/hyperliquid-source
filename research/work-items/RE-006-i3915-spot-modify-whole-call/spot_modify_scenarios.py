"""Operation sequences for the spot arm of 0x555d440. Each starts from an
empty book, then one trade at 50000 (so that the reference price of
0x38d2790, the median of the best prices and the last trade, is not 0).

place user side price lots tif client_id        (0x58fe4d0 directly)
modify user oid|c:client_id side price lots tif client_id always
clock seconds nanoseconds
Side 0 bids, 1 asks. TIF 0 ALO, 1 IOC, 2 GTC, 3 front-end market, 4 liquidation market."""
import random

C1="07070707070707070707070707070701"; C2="07070707070707070707070707070702"
TRADE=["place A 0 50000 20000 2 -","place B 1 50000 20000 2 -"]   # IDs 100, 101


def p(u,side,px,lots,tif=2,cid="-"): return f"place {u} {side} {px} {lots} {tif} {cid}"


def m(u,key,side,px,lots,tif=2,cid="-",a=0): return f"modify {u} {key} {side} {px} {lots} {tif} {cid} {a}"


def directed():
    yield "replace","AB",{},[p("A",0,49000,40000),m("A",102,0,49500,30000),m("A",102,0,49500,30000),m("B",103,0,49500,30000),
                             m("A",103,1,49500,30000),m("A",103,0,49500,30000,1),m("A",103,0,49500,30000,3),
                             m("A",103,0,49500,30000,4),m("A",103,0,49500,30000,0),m("A",104,0,49600,30000,0,"-",1)]
    yield "ask_side","AB",{},[p("B",1,51000,40000),m("B",102,1,50500,25000),m("B",103,1,50400,30000,0),m("A",104,1,50400,30000)]
    yield "alo_cross","AB",{},[p("B",1,51000,20000),p("A",0,49000,30000),m("A",103,0,51000,30000),p("A",0,49000,30000),
                               m("A",105,0,51000,30000,0,"-",1)]
    yield "always","AB",{},[p("B",1,51000,20000),p("A",0,49000,30000),m("A",103,0,51000,20000,2,"-",1),
                            m("A",999,0,49500,30000,2,"-",1),m("A",999,0,49500,30000,1,"-",1),m("B",999,1,49500,10000,1,"-",1)]
    yield "minimum","AB",{},[p("A",0,49000,30000),m("A",102,0,49000,20000),m("A",999,0,49000,20000,2,"-",1),
                             p("A",0,49000,30000),m("A",104,0,49000,20000,2,"-",1)]
    yield "checks_first","AB",{},[p("A",0,49000,30000),m("A",999,0,49000,300000),m("A",999,0,30000,30000),
                                  m("A",102,0,30000,30000),m("A",102,0,70000,30000),m("A",102,0,49000,200001),
                                  m("A",102,0,49000,200000),m("A",102,0,49000,0)]
    yield "client_ids","AB",{},[p("A",0,49000,30000,2,C1),p("A",0,49100,30000,2,C2),m("B","c:"+C1,0,49200,30000),
                                m("A","c:"+C1,0,49200,30000,2,C1),m("A","c:"+C1,0,49300,30000),m("A","c:"+C1,0,49300,30000),
                                m("A","c:"+C2,0,49150,25000,2,C1),m("A",103,0,49150,25000),m("A","c:"+C1,0,49160,25000,2,C2)]
    yield "partial","AB",{},[p("A",0,50000,40000),p("B",1,50000,10000),m("A",102,0,50000,40000),m("A",104,0,49900,25000)]
    yield "same_price","ABC",{},[p("A",0,49500,30000),p("B",0,49500,30000),m("A",102,0,49500,25000),p("C",1,49500,40000)]
    yield "short_quote","AB",{"A":(2_500_000_000,10**12)},[p("A",0,49000,30000),m("A",102,0,49000,40000),
                                                          p("A",0,49000,30000),m("A",104,0,49000,60000,2,"-",1)]
    yield "short_base","AB",{"B":(10**12,60_000_000_000)},[p("B",1,51000,30000),m("B",102,1,51000,35000),
                                                          m("B",103,1,51000,50000)]
    yield "clock","AB",{},[p("A",0,49000,30000),"clock 60 250000000",m("A",102,0,49000,30000),"clock 61 0",
                           m("A",103,0,49001,30000,0)]


def random_sequences(count=20,seed=0x555e822):
    """Random places, clock changes and modifies. A modify names a recent ID,
    usually with the user that placed it (the generator does not know which
    IDs the target actually consumed)."""
    rng=random.Random(seed)
    for n in range(count):
        users="ABC"[:rng.choice((2,3))]
        ops=list(TRADE); placed=102; owner={100:"A",101:"B"}
        for _ in range(rng.choice((10,14,18))):
            r=rng.random()
            oid=rng.randrange(max(100,placed-4),placed+1)
            side=rng.randrange(2); px=rng.choice((49800,49900,50000,50100,50200))
            lots=rng.choice((20000,25000,40000,60000))
            tif=rng.choice((2,2,2,0,0,1,3))
            cid=rng.choice(("-","-",C1,C2))
            u=rng.choice(users)
            if r<0.08:
                ops.append(f"clock {rng.randrange(25,300)} {rng.choice((0,500000000))}")
            elif r<0.6:
                u=owner.get(oid,u) if rng.random()<0.85 else u
                key=oid if rng.random()<0.8 else "c:"+rng.choice((C1,C2))
                ops.append(m(u,key,side,px,lots,tif,cid,int(rng.random()<0.25)))
                owner[placed]=u; placed+=1
            else:
                ops.append(p(u,side,px,lots,rng.choice((2,2,0,1)),cid)); owner[placed]=u; placed+=1
        yield f"random_{n}",users,{},ops


def all_scenarios():
    for name,users,funds,ops in directed():
        yield name,users,funds,TRADE+ops
    yield from random_sequences()
