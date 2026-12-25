"""Spot sequences with builders. Each starts with one trade at 50000 without a
builder (IDs 100, 101), so that `modify` has a reference price."""
import random

ORD=(0.0007,0.0004); REB=(0.0007,-0.0002); ZERO=(0.0,0.0)
C1="07070707070707070707070707070701"; C2="07070707070707070707070707070702"
TRADE=["place A 0 50000 20000 2 -","place B 1 50000 20000 2 -"]


def p(u,side,px,lots,tif=2,cid="-"): return f"place {u} {side} {px} {lots} {tif} {cid}"
def m(u,key,side,px,lots,tif=2,cid="-",a=0): return f"modify {u} {key} {side} {px} {lots} {tif} {cid} {a}"
def b(who="C",fee=50,shares="-"): return "builder -" if who is None else f"builder {who} {fee} {shares}"


def directed():
    for tag,rates in (("ord",ORD),("reb",REB),("zero",ZERO)):
        # Each side as maker and as taker, with and without shares.
        yield "maker_ask_"+tag,"AB",{},rates,[b(),p("B",1,50000,40000),b(None),p("A",0,50000,25000),p("A",0,50000,15000)]
        yield "taker_ask_"+tag,"AB",{},rates,[p("A",0,50000,40000),b(),p("B",1,50000,25000),b("C",30,"D:30000,E:70000"),p("B",1,50000,15000)]
        yield "maker_bid_"+tag,"AB",{},rates,[b("C",50,"D:25000"),p("A",0,50000,40000),b(None),p("B",1,50000,40000)]
        yield "taker_bid_"+tag,"AB",{},rates,[p("B",1,50000,40000),b(),p("A",0,50000,60000)]
        yield "both_"+tag,"AB",{},rates,[b("C",30,"D:30000,E:70000"),p("A",0,50000,40000),b("D",90),p("B",1,49900,60000),
                                         b("E",10),p("A",0,50100,30000)]
    for fee in (1,7,99,1000):
        yield f"fee_{fee}","AB",{},ORD,[b("C",fee,"D:10000,E:20000,F:33333"),p("B",1,50000,40000),p("A",0,50000,20001),p("B",1,49999,20003),
                                       p("A",0,50001,40000)]
    yield "sweep","ABC",{},ORD,[b("D",20),p("B",1,50000,20000),b("E",40,"A:50000"),p("B",1,50100,20000),b(None),p("C",1,50200,20000),
                                b("F",60),p("A",0,50200,70000)]
    yield "self_builder","AB",{},ORD,[b("B",50),p("B",1,50000,40000),b("A",50),p("A",0,50000,40000)]
    yield "self_trade","AB",{},ORD,[b(),p("B",1,50000,40000),b("D",20),p("B",0,50000,30000),p("A",0,50000,30000)]
    yield "refused","AB",{},ORD,[b(),p("B",1,50000,40000),p("A",0,50000,20000,0),p("A",0,49000,20000,1),p("A",0,50000,100),
                                 p("A",0,50000,20000,1)]
    yield "short_base","AB",{"B":(10**12,60_000_000_000)},ORD,[b(),p("B",1,51000,30000),p("B",1,51000,30000),p("A",0,51000,30000)]
    # A replacement carries the builder of the order it replaces.
    yield "modify_ask","AB",{},ORD,[b("C",30,"D:30000,E:70000"),p("B",1,51000,40000),b("F",90),m("B",102,1,50500,25000),
                                    p("A",0,50500,25000)]
    yield "modify_bid","AB",{},ORD,[b("C",30),p("A",0,49000,40000),b(None),m("A",102,0,49500,30000),p("B",1,49500,30000)]
    yield "modify_twice","AB",{},ORD,[b("C",30,"D:33333"),p("B",1,51000,40000,2,C1),b(None),m("B","c:"+C1,1,50500,25000,2,C1),
                                      m("B","c:"+C1,1,50400,26000,2,C2),p("A",0,50400,10000),p("A",0,50400,20000),m("B",104,1,50300,26000)]
    yield "modify_cross","AB",{},ORD,[b("C",30,"D:33333"),p("B",1,51000,40000),b("E",70),p("A",0,49500,60000),b(None),
                                      m("B",102,1,49500,30000,2,"-",1),m("A",103,0,49600,30000)]
    yield "modify_cross_rests","AB",{},ORD,[b("C",30,"D:33333"),p("B",1,51000,40000),b(None),p("A",0,49500,30000),
                                            m("B",102,1,49500,60000,2,"-",1),p("A",0,49500,30000)]
    # Fills of a modification are settled: both builders are credited.
    for tag,shares in (("none","-"),("whole","D:100000"),("split","D:33333,E:66666"),("over","D:60000,E:60000,F:40000"),
                       ("limit","D:101000,E:101001,F:1"),("zero","D:0,E:5"),("same","C:20000,D:20000,C:20000"),("big","D:18446744073709551615,E:7")):
        yield "credit_taker_"+tag,"AB",{},ORD,[p("A",0,49500,90000),b("C",77,shares),p("B",1,51000,40000),b(None),
                                               m("B",102+1,1,49500,30001,2,"-",1),p("A",0,51000,20000)]
        yield "credit_maker_"+tag,"AB",{},REB,[b("C",33,shares),p("B",1,50500,60000),b("F",12,"D:50000"),p("A",0,49000,40000),
                                               m("A",103,0,50500,30001,2,"-",1),m("A",999,0,50500,30007,1,"-",1)]
    yield "modify_none","AB",{},ORD,[b("C",30),p("A",0,49000,40000),m("B",999,1,50500,30000,2,"-",1),p("A",0,50500,30000)]
    yield "modify_refused","AB",{},ORD,[b("C",30),p("B",1,51000,40000),p("A",0,49500,40000),m("B",102,1,49500,30000),
                                        m("B",102,1,49500,30000),m("A",103,0,49400,100,2,"-",1),m("A",103,0,49400,30000)]
    yield "modify_not_allowed","AB",{},ORD,[b("C",30),p("B",1,51000,40000),m("B",102,0,49500,30000),m("B",102,1,50500,30000,1),
                                            m("A",102,1,50500,30000),p("A",0,51000,40000)]
    yield "modify_ioc","AB",{},ORD,[p("A",0,49500,30000),b("C",30),p("B",1,51000,40000),m("B",102+1,1,49500,60000,1,"-",1)]
    yield "clock","AB",{},ORD,[b(),p("B",1,51000,40000),"clock 60 250000000",m("B",102,1,50900,40000),"clock 61 0",p("A",0,50900,40000)]


def random_sequences(count=60,seed=0x18d0):
    rng=random.Random(seed)
    for n in range(count):
        users="ABC"; ops=[]; placed=102; owner={}
        for _ in range(rng.choice((10,14,18))):
            q=rng.random(); u=rng.choice(users); side=rng.randrange(2)
            px=rng.choice((49800,49900,50000,50100,50200)); lots=rng.choice((20000,25001,40000,60000))
            tif=rng.choice((2,2,2,2,0,1,3)); cid=rng.choice(("-","-",C1,C2))
            if q<0.25:
                ops.append(b(rng.choice(("D","E","F",None)),rng.choice((1,10,33,100,1000)),rng.choice(("-","A:50000","D:30000,E:70000","B:0,F:101001,E:55555"))))
            elif q<0.5 and owner:
                oid=rng.choice(sorted(owner)[-5:]); w,s=owner[oid]
                ops.append(m(w,oid,s if rng.random()<0.9 else side,px,lots,tif,cid,int(rng.random()<0.4)))
                owner[placed]=(w,s); placed+=1
            else:
                ops.append(p(u,side,px,lots,tif,cid)); owner[placed]=(u,side); placed+=1
        yield f"random_{n}",users,{},rng.choice((ORD,REB)),ops


def all_scenarios():
    for name,users,funds,rates,ops in [*directed(),*random_sequences()]: yield name,users,funds,rates,TRADE+ops
