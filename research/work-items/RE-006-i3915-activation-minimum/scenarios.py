"""Activations around the $10 minimum (replay_builder.py operations)."""
import random
import trailing_scenarios as ts
p,t,a,C1=ts.p,ts.t,ts.a,ts.C1


def trig(u,side,px,lots,at,market,ro=0,cid="-"): return p(u,side,px,lots,f"t{at}/{market}/1",ro,cid)


def directed():
    # A crossing order is valued at the best opposite price, not at its own.
    for bid,lots in ((50000,199),(50000,200),(49990,200),(49990,201)):
        yield f"sell_market_{bid}_{lots}","AB",[p("B",0,bid,600),trig("A",1,49000,lots,49400,1),a("A",101)]
        yield f"sell_limit_{bid}_{lots}","AB",[p("B",0,bid,600),trig("A",1,45000,lots,49400,0),a("A",101)]
    for ask,lots in ((50010,199),(50010,200),(49000,204),(49000,205)):
        yield f"buy_market_{ask}_{lots}","AB",[p("B",1,ask,600),trig("A",0,51000,lots,50600,1),a("A",101)]
        yield f"buy_limit_{ask}_{lots}","AB",[p("B",1,ask,600),trig("A",0,54000,lots,50600,0),a("A",101)]
    # Nothing to match: the order's own price, here 48601 and 50600 for a market order.
    for lots in (205,206): yield f"sell_alone_{lots}","AB",[p("B",1,50500,300),trig("A",1,49000,lots,54000,1),a("A",101)]
    for lots in (197,198): yield f"buy_alone_{lots}","AB",[p("B",0,49500,300),trig("A",0,51000,lots,46000,1),a("A",101)]
    for lots in (199,200): yield f"rest_{lots}","AB",[p("B",0,49500,300),trig("A",1,50000,lots,49400,0,0,C1),a("A",101),p("B",0,50000,300)]
    # Closing a position of 99 (300 bought, 201 sold).
    small=[p("B",1,50000,300),p("A",0,50000,300),p("B",0,49990,300),p("A",1,49990,201),p("B",0,49980,600)]
    for name,order in (("ro_market",trig("A",1,49000,99,49400,1,1)),("ro_market_all",trig("A",1,49000,0,49400,1,1)),
                       ("ro_market_more",trig("A",1,49000,500,49400,1,1)),("ro_market_part",trig("A",1,49000,98,49400,1,1)),
                       ("ro_limit",trig("A",1,49000,99,49400,0,1)),("ro_limit_part",trig("A",1,49000,98,49400,0,1)),
                       ("market",trig("A",1,49000,99,49400,1)),("market_part",trig("A",1,49000,98,49400,1)),
                       ("market_more",trig("A",1,49000,100,49400,1)),("limit",trig("A",1,49000,99,49400,0)),
                       ("adds",trig("A",0,51000,99,46000,1))):
        yield "close_"+name,"AB",small+[order,a("A",105)]
    yield "close_ro_rests","AB",small[:4]+[trig("A",1,50100,99,49400,0,1),a("A",104),p("B",0,50100,300)]
    yield "trailing","AB",[p("B",0,49990,600),t("A",1,1000,200,"-",1),a("A",101),t("A",1,1000,201,"-",1),a("A",102)]
    yield "users","APQ",[p("A",0,50000,600),trig("P",1,49000,100,49400,1),a("P",101),trig("Q",1,49000,100,49400,1),a("Q",102)]
    # A product above 2^63-2 fails the same test.
    yield "overflow","AB",[p("B",0,50000,600),trig("A",1,49000,10**15,49400,0),a("A",101)]


def randomised(count=16,seed=0x10dd):
    rng=random.Random(seed)
    for k in range(count):
        ops=[]; oid=100
        for px,side in ((49990,0),(49900,0),(50010,1),(50100,1)):
            ops.append(p("B",side,px,rng.choice((300,500)))); oid+=1
        for _ in range(8):
            u=rng.choice("AAC"); side=rng.randrange(2)
            if rng.random()<0.25: ops.append(p(u,side,49900 if side else 50100,rng.choice((201,250,300)),1)); oid+=1; continue
            ro=int(rng.random()<0.4); lots=rng.choice((50,99,100,199,200,201,250,300)+((0,) if ro else ()))
            ops+=[trig(u,side,rng.choice((49000,50000,51000)),lots,49400 if side else 50600,rng.randrange(2),ro),a(u,oid)]; oid+=1
        yield f"random_{k}","ABC",ops


def all_scenarios():
    yield from directed()
    yield from randomised()
