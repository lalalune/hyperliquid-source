"""Operation sequences for 0x555d440. Each starts from an empty book.

place user side price lots tif reduce_only client_id priority
cancel user oid
modify user oid|c:client_id side price lots tif reduce_only client_id always
clock seconds nanoseconds
Side 0 bids, 1 asks. TIF 0 ALO, 1 IOC, 2 GTC, 3 front-end market, 4 liquidation market."""
import random

C1="07070707070707070707070707070701"; C2="07070707070707070707070707070702"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",a=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {a}"


def directed():
    yield "replace","AB",[p("A",1,50000,1000),m("A",100,1,50010,900),m("A",101,1,50010,900),m("A",100,1,50010,900),
                          m("B",102,1,50010,900),m("A",102,0,50010,900),m("A",102,1,50010,900,2,1),
                          m("A",102,1,50010,900,1),m("A",102,1,50010,900,3),m("A",102,1,50010,900,4),
                          m("A",102,1,50010,900,0),m("B",999,1,50020,100,2,0,"-",1)]
    yield "bid_side","AB",[p("A",0,49990,600),m("A",100,0,49980,700),m("A",101,1,49980,700),m("A",101,0,49995,500,0)]
    yield "alo_cross","AB",[p("A",1,50000,1000),p("B",0,49990,500),m("B",101,0,50000,500),p("B",0,49990,500),
                            m("B",103,0,50000,300,2,0,"-",1)]
    yield "always","AB",[p("A",0,49000,500,0),m("A",100,0,49000,500,1,0,"-",1),p("A",0,49000,500,0),
                         m("A",103,0,49000,500,3,0,"-",1),p("B",1,50000,300),p("A",0,49000,500),
                         m("A",106,0,50000,200,1,0,"-",1),m("A",107,0,49500,300,2,0,"-",1),m("B",104,0,49500,300,2,0,"-",1)]
    yield "client_ids","AB",[p("A",1,50000,500,2,0,C1),p("A",1,50005,500,2,0,C2),m("B","c:"+C1,1,50010,500),
                             m("A","c:"+C1,1,50010,600,2,0,C1),m("A","c:"+C1,1,50020,600),m("A","c:"+C1,1,50020,600),
                             m("A","c:"+C2,1,50005,400,2,0,C1),m("A",101,1,50005,400),m("A","c:"+C1,1,50006,400,2,0,C2),
                             p("A",1,50007,100,2,0,C1),m("A","c:"+C1,1,50008,100)]
    yield "partial","AB",[p("A",1,50000,1000),p("B",0,50000,400),m("A",100,1,50000,1000),m("A",102,1,50000,300)]
    yield "margin","AB",[p("A",1,50000,1000),m("A",100,1,50000,50000),p("A",1,50000,1000),m("A",102,1,50000,1000,2,0,"-",1),
                         m("A",103,1,60000,1000,2,0,"-",1)]
    yield "reduce_only","AB",[p("A",1,50000,500),p("B",0,50000,500),p("B",1,51000,300,2,1),m("B",102,1,51000,300),
                              m("B",102,1,51000,200,2,1),m("B",103,1,51000,900,2,1),p("A",0,52000,300),m("B",104,1,51500,100,2,1)]
    yield "same_price","ABC",[p("A",1,50000,500),p("B",1,50000,500),m("A",100,1,50000,400),p("C",0,50000,600)]
    yield "clock","AB",[p("A",1,50000,500),"clock 60 250000000",m("A",100,1,50000,500),"clock 61 0",
                        m("A",101,1,50001,500,0),"cancel A 102",m("A",102,1,50001,500)]
    yield "checks_first","AB",[p("A",1,50000,500),m("A",999,1,50000,1),m("A",999,0,30000,500),m("A",100,0,30000,500),
                               m("A",100,1,50000,1),m("A",100,1,500001,500),m("A",100,1,50000,500)]
    yield "self_cross","AB",[p("A",1,50000,500),p("A",0,49990,500),m("A",101,0,50000,500),p("A",0,49990,500),
                             m("A",103,0,50000,500,2,0,"-",1)]
    yield "levels","AB",[*(p("A",1,50000+i,200) for i in range(12)),*(m("A",100+i,1,50100+i,200) for i in range(0,12,3)),
                         m("A",101,1,50101,200),p("B",0,50101,1000)]
    # A fill whose tag 6 record is not the tail constant of
    # RE-006-node115-whole-match-call (payload +0x2a0 = 0x1f4); see README.
    yield "fill_event_tail","AB",['modify B 100 0 50005 800 3 0 07070707070707070707070707070702 1', 'place B 0 50004 800 0 0 07070707070707070707070707070701 0', 'place A 1 49996 800 2 0 07070707070707070707070707070701 0', 'modify A 102 1 49996 300 3 0 - 0', 'place A 0 50003 800 2 0 - 0', 'place A 0 49998 200 2 0 07070707070707070707070707070701 0', 'modify A c:07070707070707070707070707070701 0 49997 500 0 1 - 1', 'cancel A 104', 'modify B 103 1 50004 800 3 0 - 1', 'cancel B 108', 'place A 0 50003 300 1 0 - 0', 'place B 1 50000 300 2 0 07070707070707070707070707070702 0']


def random_sequences(count=24,seed=0x555d440):
    """Random places, cancels, clock changes and modifies. A modify names a
    recent ID, usually with the user that placed it (the generator does not
    know which IDs the target actually consumed)."""
    rng=random.Random(seed)
    for n in range(count):
        users="ABCD"[:rng.choice((2,3,4))]
        ops=[]; placed=100; owner={}
        for _ in range(rng.choice((12,18,24))):
            r=rng.random()
            oid=rng.randrange(max(100,placed-4),placed+1)
            side=rng.randrange(2); px=50000+rng.randrange(-5,6)
            lots=rng.choice((100,200,300,500,800))
            tif=rng.choice((2,2,2,0,0,1,3))
            cid=rng.choice(("-","-",C1,C2))
            u=rng.choice(users)
            if r<0.1:
                ops.append(f"cancel {owner.get(oid,u)} {oid}")
            elif r<0.15:
                ops.append(f"clock {rng.randrange(25,300)} {rng.choice((0,500000000))}")
            elif r<0.55:
                u=owner.get(oid,u) if rng.random()<0.85 else u
                key=oid if rng.random()<0.8 else "c:"+rng.choice((C1,C2))
                ops.append(m(u,key,side,px,lots,tif,int(rng.random()<0.1),cid,int(rng.random()<0.25)))
                owner[placed]=u; placed+=1
            else:
                ops.append(p(u,side,px,lots,tif,0,cid)); owner[placed]=u; placed+=1
        yield f"random_{n}",users,ops


def all_scenarios():
    yield from directed()
    yield from random_sequences()
