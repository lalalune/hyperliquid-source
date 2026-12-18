"""Operation sequences. Each starts from an empty book with the named users.

place user side price lots tif reduce_only client_id priority
cancel user oid
clock seconds nanoseconds
Side 0 bids, 1 asks. TIF 0 ALO, 1 IOC, 2 GTC, 3 front-end market, 4 liquidation market."""
import random

CID="0707070707070707070707070707070"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def directed():
    yield "empty_book_rest","AB",[p("A",1,50000,1000)]
    yield "empty_book_bid","AB",[p("A",0,50000,1000)]
    yield "rest_without_cross","AB",[p("A",1,50000,1000),p("B",0,49999,1000),p("B",1,50001,300),p("A",0,49998,400)]
    for side in (0,1):
        o=1-side
        yield f"exact_cross_{side}","AB",[p("A",o,50000,1000),p("B",side,50000,1000)]
        yield f"taker_partial_{side}","AB",[p("A",o,50000,400),p("B",side,50000,1000)]
        yield f"maker_partial_{side}","AB",[p("A",o,50000,1000),p("B",side,50000,400)]
        yield f"time_priority_{side}","ABC",[p("A",o,50000,500),p("B",o,50000,500),p("C",side,50000,700),p("C",side,50000,700)]
        better=49990 if o==1 else 50010
        yield f"sweep_two_levels_{side}","ABC",[p("A",o,50000,500),p("B",o,better,500),p("C",side,50000,800),p("C",side,50000,800)]
        worse=50010 if o==1 else 49990
        yield f"price_improvement_{side}","ABC",[p("A",o,50000,300),p("B",o,worse,300),p("C",side,worse,1000)]
    yield "self_trade","AB",[p("A",1,50000,500),p("B",1,50000,500),p("A",0,50000,800)]
    yield "self_trade_only","A",[p("A",1,50000,500),p("A",0,50000,800)]
    yield "self_trade_ioc","AB",[p("A",1,50000,500),p("A",0,50000,800,1)]
    yield "protected_pair","PQA",[p("P",1,50000,500),p("A",1,50000,500),p("Q",0,50000,700),p("A",0,50000,300)]
    yield "protected_and_other","PB",[p("P",1,50000,500),p("B",0,50000,300),p("P",0,50000,300)]
    yield "ioc","AB",[p("A",0,50000,500,1),p("B",1,50000,500),p("A",0,50000,200,1),p("A",0,50000,500,1),p("A",0,50000,500,1)]
    yield "market_tifs","AB",[p("B",1,50000,500),p("A",0,50100,200,3),p("A",0,50100,400,4),p("A",0,50100,400,3)]
    yield "alo","AB",[p("A",1,50000,500,0),p("B",0,50000,500,0),p("B",0,49999,500,0),p("A",1,49999,200,0),p("A",1,50010,200,0)]
    yield "reduce_only_taker","AB",[p("A",1,50000,500,2,1),p("B",1,50000,500),p("A",0,50000,300),p("A",1,49000,500,2,1),
                                   p("A",0,50000,500,2,1),p("B",0,50000,300)]
    yield "reduce_only_zero_size","AB",[p("A",1,50000,800),p("B",0,50000,800),p("B",1,51000,0,2,1),p("A",0,51000,300),p("A",0,51000,600)]
    yield "reduce_only_maker_wrong_side","AB",[p("A",1,50000,500),p("B",0,50000,500),p("B",0,49000,300,2,1),
                                              p("A",1,49000,300)]
    yield "reduce_only_maker_flips","ABC",[p("A",1,50000,400),p("B",0,50000,400),p("B",1,51000,400,2,1),p("B",1,51000,300),
                                         p("C",0,51000,300),p("C",0,51000,600)]
    yield "reduce_only_maker_capped","ABC",[p("A",1,50000,400),p("B",0,50000,400),p("B",1,51000,400,2,1),
                                          p("B",0,49000,300),p("C",0,52000,300),p("C",0,51000,700)]
    yield "reduce_only_trimmed","ABC",[p("A",1,50000,600),p("B",0,50000,600),p("B",1,51000,600,2,1),p("B",1,52000,600,2,1),
                                     p("C",1,50000,400),p("B",1,50000,400),p("A",0,50000,800)]
    yield "reduce_only_cancel","AB",[p("A",1,50000,500),p("B",0,50000,500),p("B",1,51000,300,2,1),p("B",1,52000,300,2,1),
                                    "cancel B 102",p("A",0,52000,300),"cancel B 103"]
    yield "reduce_only_self_trade_ioc","AB",[p("A",1,50000,500),p("B",0,50000,500),p("B",1,51000,300,2,1),
                                            p("B",0,51000,300,1),p("A",0,51000,300),p("B",1,51000,300,2,1),p("A",0,51000,600)]
    yield "cancel","ABC",[p("A",1,50000,500,2,0,CID+"1"),p("B",1,50000,500),p("C",1,50000,500,2,0,CID+"2"),
                          "cancel B 101","cancel C 101","cancel C 105","cancel A 100",p("B",0,50000,300),"cancel C 102",
                          p("A",1,50000,300,2,0,CID+"1"),"cancel A 105"]
    yield "cancel_level_and_reuse","AB",[p("A",1,50000,500),p("A",1,50010,500),p("A",0,49000,500),"cancel A 100",
                                        p("B",1,50000,500),p("B",1,50005,500),"cancel A 102",p("B",0,49900,300),p("A",0,50010,1000)]
    yield "duplicate_client_id","AB",[p("A",1,50000,500,2,0,CID+"1"),p("A",1,50001,500,2,0,CID+"1"),p("B",1,50001,500,2,0,CID+"1"),
                                     p("B",0,50001,1000),p("A",1,50002,500,2,0,CID+"1")]
    yield "duplicate_client_id_cancel","AB",[p("A",1,50000,500,2,0,CID+"1"),p("A",1,50001,500,2,0,CID+"1"),"cancel A 100",
                                            p("A",1,50002,500,2,0,CID+"1"),"cancel A 101",p("B",0,50002,700)]
    yield "cancel_wrong_owner","AB",[p("A",1,50000,500),"cancel B 100","cancel A 101","cancel A 100","cancel A 100"]
    yield "min_notional","AB",[p("A",1,50000,199),p("A",1,50000,200),p("B",0,50000,150),p("B",0,50000,50,1)]
    yield "price_band","AB",[p("A",1,90000,500),p("A",0,10000,500),p("A",1,65000,500),p("B",0,70000,600)]
    yield "price_band_rest","AB",[p("A",1,50000,500),p("B",0,70000,800)]
    yield "insufficient_taker","AB",[p("A",1,50000,5000),p("B",0,50000,5000)],{"B":3000000}
    yield "insufficient_maker","AB",[p("A",1,50000,400),p("B",0,50000,400)],{"A":900000}
    yield "many_levels","AB",[*(p("A",1,50000+i,200) for i in range(14)),*(p("B",0,49990-i,200) for i in range(13)),
                              p("B",0,50020,1700),p("A",1,49970,3000)]
    yield "priority_ioc","AB",[p("A",1,50000,500),p("B",0,50000,300,1,0,"-",5),p("B",0,50000,300,2,0,"-",5)]
    yield "priority_alo","AB+",[p("A",0,49000,500,0,0,"-",7),p("B",0,49000,500,0,0,"-",9),p("B",0,49000,500,0),
                               p("A",1,49000,1000),"clock 200 0",p("A",0,49000,500,0,0,"-",8),p("B",1,49000,500)]
    yield "clock","AB",["clock 40 500000000",p("A",1,50000,500),"clock 41 0",p("B",0,50000,300),"cancel A 100"]


def random_sequences(count=40,seed=0x5901dd0):
    rng=random.Random(seed)
    for n in range(count):
        users="ABCDE"[:rng.choice((2,3,4,5))]+("PQ" if n%5==0 else "")
        ops=[]; placed=100
        for _ in range(rng.choice((10,15,20))):
            r=rng.random()
            if r<0.15 and placed>100:
                ops.append(f"cancel {rng.choice(users)} {rng.randrange(100,placed)}"); continue
            if r<0.2:
                ops.append(f"clock {rng.randrange(25,300)} {rng.choice((0,500000000))}"); continue
            side=rng.randrange(2); px=50000+rng.randrange(-6,7)
            lots=rng.choice((0,200,250,300,500,700,1000)) 
            ro=int(lots==0 or rng.random()<0.15)
            tif=rng.choice((2,2,2,2,0,1,3))
            cid=rng.choice(("-","-","-",CID+str(rng.randrange(4))))
            ops.append(p(rng.choice(users),side,px,lots,tif,ro,cid)); placed+=1
        yield f"random_{n}",users,ops


def all_scenarios():
    yield from directed()
    yield from random_sequences()
