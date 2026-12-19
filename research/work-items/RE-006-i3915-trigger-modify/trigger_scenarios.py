"""Operation sequences with trigger orders for 0x555d440. Each starts from
an empty book. Formats as in RE-006-i3915-modify-whole-call; a modify TIF of
`t<trigger>/<market>/<tpsl>` makes the new order a trigger order."""
import random

C1="07070707070707070707070707070701"; C2="07070707070707070707070707070702"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",a=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {a}"


def t(trig,market=0,kind=0): return f"t{trig}/{market}/{kind}"


def directed():
    # Limit -> trigger and back, with and without `always`.
    yield "limit_to_trigger","AB",[p("A",1,50000,1000),m("A",100,1,50000,1000,t(49000)),m("A",999,1,50000,1000,t(49000)),
                                   m("B",100,1,50000,1000,t(49000)),m("A",100,0,50000,1000,t(51000)),m("A",100,1,50000,1000,t(49000),1),
                                   m("A",100,1,50000,1000,t(49000),0,"-",1),m("A",101,1,50010,800),m("A",101,1,50010,800,2,0,"-",1)]
    yield "trigger_to_trigger","AB",[m("A",999,1,50000,1000,t(49000),0,"-",1),m("A",100,1,50005,900,t(49500,1,0)),
                                     m("A",101,1,50005,900,t(49500,0,1)),m("A",102,1,50005,900,t(49500,1,1),0,"-",1),
                                     m("A",103,0,50005,900,t(51000)),m("A",103,1,50005,900,t(49500),1),m("B",103,1,50005,900,t(49500)),
                                     m("A",103,1,50005,900,0),m("A",103,1,50005,900,3)]
    yield "trigger_to_limit","AB",[m("A",999,1,50000,1000,t(49000),0,"-",1),m("A",100,1,50000,1000),m("A",100,1,50000,1000,2,0,"-",1),
                                   m("A",999,0,49000,1000,t(48000,1,1),0,"-",1),m("A",102,0,49000,1000,1,0,"-",1),
                                   m("A",999,0,49000,1000,t(48000,1,1),0,"-",1),p("B",1,48990,500),m("A",104,0,49000,1000,2,0,"-",1)]
    yield "client_ids","AB",[p("A",1,50000,1000,2,0,C1),m("A",999,1,50000,1000,t(49000),0,C1,1),m("A","c:"+C1,1,50000,900,t(49100)),
                             m("A","c:"+C1,1,50000,900,t(49100),0,C2),m("A","c:"+C2,1,50000,900,t(49200),0,C1),
                             "cancel A 100",m("A","c:"+C1,1,50000,800,t(49300),0,C1),m("B","c:"+C1,1,50000,800,t(49300),0,C1,1),
                             m("A","c:"+C1,1,50001,800,2,0,C1,1),m("A","c:"+C1,1,50001,800,t(49000),0,C2,1),m("A","c:"+C2,1,50001,800,0)]
    yield "duplicates","AB",[m("A",999,1,50000,1000,t(49000),0,C1,1),m("A",999,1,50000,1000,t(48000),0,C1,1),m("A","c:"+C1,1,50000,1000,t(47000),0,C1),
                             p("A",1,50000,1000,2,0,C1),m("A",100,1,50000,1000,t(46000),0,C1),"cancel A 103",m("A","c:"+C1,1,50000,1000,t(45000),0,C1)]
    yield "reduce_only","AB",[p("B",0,50000,500),p("A",1,50000,500),m("A",999,0,50000,100,t(51000),1,"-",1),m("A",999,0,50000,900,t(51000),1,"-",1),
                              m("A",999,1,50000,0,t(49000),1,"-",1),m("A",102,0,50000,0,t(51000),1,"-",1),m("A",103,0,50000,200,t(51000),1),
                              m("A",105,0,50000,300,t(52000,1,1),1),p("B",1,50000,500),m("A",106,0,50000,300,t(52000,1,1),1)]
    yield "conversion","AB",[m("A",999,1,50000,1000,t(49000)),m("A",999,1,50000,1000,t(49000),0,"-",1),m("A",100,1,50000,1000,t(30000),0,"-",1),
                             m("A",100,1,50000,0,t(49000),0,"-",1),m("A",100,1,50000,1000,t(4900),0,"-",1),
                             m("A",100,1,50000,1000,t(4900),0,"-",1),m("A",100,1,50000,1000,t(500001),0,"-",1), "cancel A 100",m("A",100,1,50000,50000,t(49000),0,"-",1)]
    yield "cancel","AB",[m("A",999,1,50002,100,t(49997,1,1),0,"-",1),m("A",999,0,50004,500,t(50009),0,C1,1),
                         m("A",999,1,50000,0,t(49000,0,1),1,"-",1),p("A",1,50010,500,2,0,C1),"cancel B 100","cancel A 100",
                         "cancel A 100","cancel A 101","cancel A 102","cancel A 103",m("A","c:"+C1,1,50010,500)]
    # Open-order cap (0x5495210): refused at 1000 open orders, with or
    # without reduce-only; the refused order still consumes its ID.
    yield "cap","AB",[m("A",999,1,50000,500,t(49000),0,"-",1),"opened A 999",m("A",999,1,50000,500,t(49000),0,"-",1),
                      m("A",999,1,50000,500,t(49000),1,"-",1),m("A",999,1,50000,500,t(49000),0,"-",1),"opened A 1000",
                      m("A",101,1,50000,500,t(48000),0,"-",0),m("A",999,1,50000,0,t(49000),1,"-",1),"opened A 5",
                      m("A",999,1,50000,500,t(49000),0,C1,1),p("A",1,50000,500)]
    yield "clock","AB",[m("A",999,1,50000,500,t(49000),0,"-",1),"clock 60 250000000",m("A",100,1,50000,500,t(49000)),"clock 61 0",
                        m("A",101,1,50001,500,t(49001),0,"-",1),m("B",999,0,50000,500,t(51000),0,"-",1)]
    yield "many","ABC",[*(m(u,999,i%2,50000+i,100*(i+1),t(49000+10*i if i%2 else 51000-10*i,i%3%2,i%2),0,"-",1)
                          for i,u in zip(range(14),"ABCABCABCABCAB")),
                        *(m("A",100+i,i%2,50000+i,100*(i+1),t(49500 if i%2 else 50500),0,"-",i%2) for i in range(0,14,3))]


def random_sequences(count=24,seed=0x7219):
    """Random places, cancels, clock changes and modifies whose new order is
    a limit or a trigger order. IDs are guessed from the operation count."""
    rng=random.Random(seed)
    for n in range(count):
        users="ABCD"[:rng.choice((2,3,4))]
        ops=[]; placed=100; owner={}
        for _ in range(rng.choice((12,18,24))):
            r=rng.random()
            oid=rng.randrange(max(100,placed-4),placed+1)
            side=rng.randrange(2); px=50000+rng.randrange(-5,6)
            lots=rng.choice((100,200,300,500,800))
            cid=rng.choice(("-","-",C1,C2))
            u=rng.choice(users)
            if r<0.08:
                ops.append(f"cancel {owner.get(oid,u)} {oid}")
            elif r<0.12:
                ops.append(f"clock {rng.randrange(25,300)} {rng.choice((0,500000000))}")
            elif r<0.7:
                u=owner.get(oid,u) if rng.random()<0.85 else u
                key=oid if rng.random()<0.8 else "c:"+rng.choice((C1,C2))
                if rng.random()<0.6:
                    trig=px+rng.choice((-1,1))*rng.choice((5,50,500))
                    tif=t(trig,rng.randrange(2),rng.randrange(2))
                else:
                    tif=rng.choice((2,2,0,0,1,3))
                ops.append(m(u,key,side,px,lots,tif,int(rng.random()<0.1),cid,int(rng.random()<0.4)))
                owner[placed]=u; placed+=1
            else:
                ops.append(p(u,side,px,lots,rng.choice((2,2,0)),0,cid)); owner[placed]=u; placed+=1
        yield f"random_{n}",users,ops


def all_scenarios():
    yield from directed()
    yield from random_sequences()
