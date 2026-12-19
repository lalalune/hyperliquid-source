"""Operation sequences for the activation 0x58f1c20 of stored orders. Each
starts from an empty book (formats of RE-006-i3915-modify-whole-call and
RE-006-i3915-trigger-modify, plus `activate <user> <oid>`). A stored order is
created by `modify <user> 999 ... t<trigger>/<market>/<kind> ... 1` (always,
no old order)."""
import random

C1="07070707070707070707070707070701"; C2="07070707070707070707070707070702"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def s(u,side,px,lots,trig,market=0,kind=0,ro=0,cid="-"):
    """Store a trigger order (modify of a missing order with always)."""
    return f"modify {u} 999 {side} {px} {lots} t{trig}/{market}/{kind} {ro} {cid} 1"


def a(u,oid): return f"activate {u} {oid}"


def directed():
    yield "missing","AB",[a("A",100),s("A",1,50000,700,49000),a("B",100),a("A",101),a("A",100),"clock 30 0",a("A",100)]
    yield "limit_sell_cross","AB",[p("B",0,49990,300),s("A",1,49980,1000,49000),"clock 40 0",a("A",101),a("A",101)]
    yield "limit_buy_rest","AB",[p("B",1,50020,300),s("A",0,50010,400,51000,1,0),"clock 41 7",a("A",101),p("B",1,50005,100)]
    yield "limit_buy_cross","AB",[p("B",1,50010,300),p("B",1,50030,300),s("A",0,50020,800,51000,0,0,0,C1),"clock 42 0",a("A",102)]
    yield "market_sell","AB",[p("B",0,49990,300),p("B",0,49000,200),s("A",1,49000,1000,49000,1,1),"clock 40 0",a("A",102)]
    yield "market_buy","AB",[p("B",1,50010,300),s("A",0,52000,200,51000,1,1),"clock 40 0",a("A",101)]
    yield "market_buy_wide","AB",[p("B",1,50010,300),s("A",0,52000,200,45000,0,1),a("A",101)]
    yield "refused_far","AB",[p("B",0,40000,300),s("A",1,49000,500,49000,1,0),a("A",101),p("B",0,49500,100),a("A",101)]
    yield "self_trade","AB",[p("A",0,49995,300),p("B",0,49990,300),s("A",1,49990,500,49000,0,0),a("A",102)]
    yield "no_size_no_position","AB",[p("B",0,49990,300),s("A",1,50000,0,49000,0,1,1),"clock 40 0",a("A",101)]
    yield "no_size_position","AB",[p("B",0,50000,300),p("A",1,50000,300),p("B",0,49990,500),
                                   s("A",0,51000,0,51000,1,1,1),s("A",1,49000,0,49000,0,0,1),"clock 50 0",a("A",103),p("B",1,50000,200),a("A",103),a("A",104)]
    yield "reduce_only","AB",[p("B",0,50000,300),p("A",1,50000,300),p("B",1,50010,800),
                              s("A",0,50020,500,51000,0,0,1),s("A",0,50020,100,51000,0,1,1),a("A",103),a("A",102)]
    yield "client_id","AB",[p("B",1,50010,100),s("A",0,50000,300,51000,0,0,0,C1),s("A",0,50000,300,51000,0,1,0,C2),
                            a("A",101),"modify A c:"+C1+" 0 50001 300 2 0 "+C1+" 0",a("A",102)]
    yield "after_cancel","AB",[p("B",0,49990,300),s("A",1,49000,300,49000,1,1),"cancel A 101",a("A",101)]


def randomised(count=24,seed=0x7a11):
    """Liquidity on both sides first, then places, stored orders, activations
    (mostly of a live stored order, sometimes of a spent one or by the other
    user) and clock steps."""
    rng=random.Random(seed)
    for k in range(count):
        users="ABC"; oid=100; stored=[]; ops=[]
        for px,side in ((49990,0),(49980,0),(50010,1),(50020,1)):
            ops.append(p(rng.choice("BC"),side,px,rng.choice((300,500,800)))); oid+=1
        for _ in range(rng.choice((10,14,18))):
            u=rng.choice(users); side=rng.randrange(2); r=rng.random()
            px=rng.choice((49970,49990,50000,50010,50030))
            if r<0.25:
                ops.append(p(u,side,px,rng.choice((300,400,600)),rng.choice((1,2,2,2)),0)); oid+=1
            elif r<0.55:
                trig=rng.choice((48500,49000,49500,50000,50500,51000,51500))
                lots=rng.choice((0,300,500,900))  # size 0 (absent) only with reduce-only (else 0x62, no ID)
                ops.append(s(u,side,px,lots,trig,rng.randrange(2),rng.randrange(2),
                             1 if lots==0 else rng.choice((0,0,1)),rng.choice(("-","-",C1)))); stored.append((u,oid)); oid+=1
            elif r<0.92 and stored:
                who,o=rng.choice(stored); other=rng.random()<0.15
                ops.append(a(rng.choice([c for c in users if c!=who]) if other else who,o))
                if not other and rng.random()<0.9: stored.remove((who,o))
            else:
                ops.append(f"clock {30+k+len(ops)} {rng.randrange(3)}")
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
