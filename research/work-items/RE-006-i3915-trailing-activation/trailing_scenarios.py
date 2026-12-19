"""Operation sequences for trailing-stop orders: placement 0x5569000 and
activation 0x58f1c20. Each starts from an empty book (formats of
RE-006-i3915-modify-whole-call, RE-006-i3915-trigger-modify and
RE-006-i3915-trigger-activation, plus `trail` and `cap`, see replay_trailing.py).
Sizes and prices of `trail` are book units (the oracle is 50000)."""
import random

C1="07070707070707070707070707070701"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def t(u,mode,amount,lots,act="-",sell=0,ro=0):
    return f"trail {u} {mode} {amount} {lots} {act} {sell} {ro}"


def s(u,side,px,lots,trig,market=0,kind=0,ro=0,cid="-"):
    """Store a trigger order (modify of a missing order with always)."""
    return f"modify {u} 999 {side} {px} {lots} t{trig}/{market}/{kind} {ro} {cid} 1"


def a(u,oid): return f"activate {u} {oid}"


BOOK=[p("B",0,49990,300),p("B",0,49900,300),p("B",1,50010,300),p("B",1,50100,300)]  # oids 100..103


def directed():
    yield "pct_buy","AB",BOOK+[t("A",0,5000,500),a("A",104),a("A",104)]
    yield "pct_sell","AB",BOOK+[t("A",0,2000,400,"-",1),"clock 40 0",a("A",104)]
    yield "px_buy","AB",BOOK+[t("A",1,1000,200),a("A",104)]
    yield "px_sell","AB",BOOK+[t("A",1,1000,700,"-",1),a("A",104)]
    yield "activation_reached","AB",BOOK+[t("A",0,3000,300,49000,1),t("A",0,3000,300,51000,0),t("A",1,500,300,50000,1),
                                         a("A",104),a("A",105),a("A",106)]
    yield "activation_waiting","AB",BOOK+[t("A",0,3000,300,51000,1),t("A",1,500,300,49000,0),a("A",104),a("A",105)]
    yield "no_liquidity","AB",[t("A",0,1000,300),t("A",1,200,300,"-",1),a("A",100),a("A",101),p("B",0,49000,300),a("A",101)]
    yield "price_refused","AB",BOOK+[t("A",0,50000,300,"-",1),t("A",0,50000,300),a("A",104),a("A",105)]
    yield "reduce_only","AB",BOOK+[t("A",0,1000,300,"-",1,1),a("A",104),p("A",0,50010,200),t("A",0,1000,300,"-",1,1),a("A",106)]
    yield "self_trade","AB",[p("A",1,50010,300),p("B",1,50020,300),t("A",0,1000,500),a("A",102)]
    yield "other_user","AB",BOOK+[t("A",0,1000,300),a("B",104),"cancel B 104",a("A",104)]
    yield "cancel","AB",BOOK+[t("A",0,1000,300),t("A",1,100,300,"-",1),"cancel A 104",a("A",104),a("A",105)]
    yield "cap","AB",BOOK+["cap 1",t("A",0,1000,300),t("B",0,1000,300),"cap 0",t("A",0,1000,300),"cap 3",t("A",0,1000,300),a("A",104),t("B",0,1000,300)]
    yield "per_user","AB",BOOK+[t("A",0,1000+i,300) for i in range(11)]+[t("B",0,1000,300),a("A",104),t("A",0,999,300)]
    yield "shape_refusals","AB",BOOK+[t("A",1,50000,300,"-",1),t("A",0,1000,1),t("A",0,1000,10**9),t("A",0,1000,10**13),t("A",0,1000,10**14),t("A",0,50001,300,"-",1),t("A",0,1000,300)]
    # `best` writes value +0xd0 (world input; see replay_trailing.py).
    yield "best_moved_sell","AB",BOOK+[t("A",0,2000,400,"-",1),"best A 104 52000",a("A",104)]
    yield "best_moved_buy","AB",BOOK+[t("A",0,2000,300),"best A 104 48000",a("A",104)]
    yield "best_moved_px","AB",BOOK+[t("A",1,700,300,"-",1),t("A",1,700,300),"best A 104 50600","best A 105 49400",a("A",104),a("A",105)]
    yield "waiting_given_best","AB",BOOK+[t("A",0,3000,300,51000,1),"best A 104 51500",a("A",104)]
    yield "px_exhausted","AB",BOOK+[t("A",1,500,300,"-",1),"best A 104 500",a("A",104),"best A 104 501",a("A",104)]
    yield "px_carry","AB",BOOK+[t("A",1,500,300),"best A 104 18446744073709551116",a("A",104),"best A 104 18446744073709551115",a("A",104)]
    yield "mixed_trigger","AB",BOOK+[s("A",1,49000,300,49500,1,1),t("A",0,1000,300,"-",1),a("A",105),a("A",104)]


def randomised(count=24,seed=0x7a12):
    """Liquidity on both sides first, then places, trailing orders (immediate or
    waiting), activations (mostly of a live trailing order, sometimes of a spent
    one or by the other user), cancels and clock steps."""
    rng=random.Random(seed)
    for k in range(count):
        users="ABC"; oid=100; trailing=[]; ops=[]
        for px,side in ((49990,0),(49980,0),(50010,1),(50020,1)):
            ops.append(p(rng.choice("BC"),side,px,rng.choice((300,500,800)))); oid+=1
        for _ in range(rng.choice((10,14,18))):
            u=rng.choice(users); r=rng.random()
            if r<0.2:
                side=rng.randrange(2); px=rng.choice((49970,49990,50000,50010,50030))
                ops.append(p(u,side,px,rng.choice((300,400,600)),rng.choice((1,2,2,2)),0)); oid+=1
            elif r<0.55:
                mode=rng.randrange(2)
                amount=rng.choice((100,1000,5000,20000)) if mode==0 else rng.choice((10,100,500,2000))
                act=rng.choice(("-","-",49000,49500,50500,51000))
                ops.append(t(u,mode,amount,rng.choice((300,600,900,1500)),act,rng.randrange(2),rng.choice((0,0,1))))
                trailing.append((u,oid)); oid+=1
            elif r<0.85 and trailing:
                who,o=rng.choice(trailing); other=rng.random()<0.15
                ops.append(a(rng.choice([c for c in users if c!=who]) if other else who,o))
                if not other and rng.random()<0.8: trailing.remove((who,o))
            elif r<0.92 and trailing:
                who,o=rng.choice(trailing); ops.append(f"cancel {who} {o}"); trailing.remove((who,o))
            else:
                ops.append(f"clock {30+k+len(ops)} {rng.randrange(3)}")
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
