"""Operation sequences for the stored-order scan 0x591c1e0 (formats of
RE-006-i3915-trailing-activation plus `mark`, `scan` and `sweep`, see
replay_scan.py). Each starts from an empty book; book units, oracle 50000."""
import random

C1="07070707070707070707070707070701"


def p(u,side,px,lots,tif=2,ro=0,cid="-",bid=0):
    return f"place {u} {side} {px} {lots} {tif} {ro} {cid} {bid}"


def t(u,mode,amount,lots,act="-",sell=0,ro=0):
    return f"trail {u} {mode} {amount} {lots} {act} {sell} {ro}"


def s(u,side,px,lots,trig,market=0,kind=0,ro=0,cid="-"):
    """Store a trigger order (modify of a missing order with always)."""
    return f"modify {u} 999 {side} {px} {lots} t{trig}/{market}/{kind} {ro} {cid} 1"


def m(px): return f"mark {px}"


SCAN="scan"
BOOK=[p("B",0,49990,300),p("B",0,49900,300),p("B",1,50010,300),p("B",1,50100,300)]  # oids 100..103


def directed():
    # A sell trails the price up: best follows a rising price, the trigger is
    # best * (1 - amount/100000); a price at or below the trigger selects it.
    yield "sell_follows","AB",BOOK+[t("A",0,2000,400,"-",1),SCAN,m(52000),SCAN,m(51000),SCAN,m(50960),SCAN,m(50959),SCAN,m(53000),SCAN]
    yield "buy_follows","AB",BOOK+[t("A",0,2000,300),SCAN,m(48000),SCAN,m(48500),SCAN,m(48960),SCAN,m(48961),SCAN,m(47000),SCAN]
    yield "px_mode","AB",BOOK+[t("A",1,700,300,"-",1),t("A",1,700,300),SCAN,m(50600),SCAN,m(49900),SCAN,m(49300),SCAN,m(50800),SCAN]
    # `best` writes value +0xd0 directly (world input of RE-006-i3915-trailing-activation):
    # a sell whose best does not exceed the amount, a buy whose best + amount carries.
    yield "px_exhausted","AB",BOOK+[t("A",1,500,300,"-",1),"best A 104 500",m(1),SCAN,m(500),SCAN,m(501),SCAN,m(1),SCAN]
    yield "px_carry","AB",BOOK+[t("A",1,500,300),"best A 104 18446744073709551116",m(18446744073709551615),SCAN,
                                "best A 104 18446744073709551115",SCAN,m(18446744073709551613),SCAN]
    # Waiting orders: best stays 0 until the price reaches the activation price;
    # that pass sets best only.
    yield "waiting_sell","AB",BOOK+[t("A",0,3000,300,51000,1),SCAN,m(50999),SCAN,m(51000),SCAN,m(52000),SCAN,m(50000),SCAN]
    yield "waiting_buy","AB",BOOK+[t("A",1,500,300,49000,0),SCAN,m(49001),SCAN,m(48000),SCAN,m(48400),SCAN,m(48500),SCAN]
    yield "waiting_jump","AB",BOOK+[t("A",0,3000,300,51000,1),m(40000),SCAN,m(52000),SCAN,SCAN,m(40000),SCAN]
    # The notional guard: price times size above u64::MAX / 10 leaves best alone.
    yield "notional_guard","AB",BOOK+[t("A",0,1000,300,"-",1),m(6148914691236517),SCAN,m(6148914691236518),SCAN,m(6148914691236516),SCAN]
    yield "waiting_guard","AB",BOOK+[t("A",0,1000,300,51000,1),m(6148914691236518),SCAN,m(6148914691236517),SCAN]
    # No best bid or no best ask: the scan returns none and changes nothing.
    yield "one_sided","AB",[p("B",0,49990,300),t("A",0,2000,300,"-",1),m(52000),SCAN,p("B",1,50010,300),SCAN,"cancel B 100",SCAN]
    yield "empty","AB",[SCAN,p("B",0,49990,300),p("B",1,50010,300),SCAN,p("B",1,50003,300),SCAN]
    # Several selected orders: the order of the result rows.
    yield "order","ABC",BOOK+[t("A",0,1000,900,"-",1),t("B",0,1000,300,"-",1),t("C",0,1000,600,"-",1),t("A",0,1000,300,"-",1),
                              t("C",0,1000,1500,"-",1),m(40000),SCAN,"sweep"]
    yield "order_buy","ABC",BOOK+[t("C",0,500,700),t("A",0,500,700),t("B",1,10,200),m(60000),SCAN,"sweep"]
    # Reduce-only: the size the scan sorts by comes from the position.
    yield "reduce_only","AB",BOOK+[p("A",0,50010,200),t("A",0,1000,300,"-",1,1),t("A",0,1000,100,"-",1,1),t("A",0,1000,250,"-",1,0),
                                   t("A",0,1000,300,"-",0,1),m(40000),SCAN,m(60000),SCAN,"sweep"]
    # Trigger orders (tag 2) in the same walk.
    yield "triggers","AB",BOOK+[s("A",1,49000,300,49500,1,1),s("A",0,51000,300,50500,1,1),s("A",1,49000,300,50500,1,0),
                                s("A",0,51000,300,49500,1,0),SCAN,m(49500),SCAN,m(50500),SCAN,m(49499),SCAN]
    yield "mixed","AB",BOOK+[s("A",1,49000,300,49500,1,1),t("A",0,1000,300,"-",1),t("B",0,2000,300),m(49000),SCAN,"sweep",m(52000),SCAN,"sweep"]
    # After the scan the activation uses the moved best; the stored price is the
    # one the scan wrote.
    yield "scan_then_activate","AB",BOOK+[t("A",0,2000,400,"-",1),m(53000),SCAN,"activate A 104",m(51900),SCAN,"sweep"]
    # An activated trailing order that rests (no ask at or below its price):
    # then cancelled, or filled by a later sell.
    REST=[p("C",0,49990,300),p("B",1,50010,300),p("C",1,51000,300),t("B",0,1000,300),m(45000),SCAN,m(46000),"sweep"]
    yield "rest_then_cancel","ABC",REST+["cancel B 103",SCAN]
    yield "rest_then_fill","ABC",REST+[p("A",1,49995,300),SCAN]
    yield "rest_then_partial","ABC",REST+[p("A",1,49995,250),SCAN,"cancel B 103",SCAN]
    yield "cancel","AB",BOOK+[t("A",0,2000,400,"-",1),t("A",0,2000,400,"-",1),"cancel A 104",m(40000),SCAN]


def randomised(count=24,seed=0x7a13):
    """Liquidity on both sides first, then places, trailing and trigger orders,
    price moves, scans, sweeps, cancels and clock steps."""
    rng=random.Random(seed)
    for k in range(count):
        users="ABC"; oid=100; live=[]; ops=[]
        for px,side in ((49990,0),(49980,0),(50010,1),(50020,1)):
            ops.append(p(rng.choice("BC"),side,px,rng.choice((300,500,800)))); oid+=1
        mark=50000
        for _ in range(rng.choice((12,16,20))):
            u=rng.choice(users); x=rng.random()
            if x<0.1:
                side=rng.randrange(2); px=rng.choice((49970,49990,50000,50010,50030))
                ops.append(p(u,side,px,rng.choice((300,400,600)),rng.choice((1,2,2,2)),0)); oid+=1
            elif x<0.4:
                mode=rng.randrange(2)
                amount=rng.choice((100,1000,5000,20000)) if mode==0 else rng.choice((10,100,500,2000))
                act=rng.choice(("-","-",49000,49500,50500,51000))
                ops.append(t(u,mode,amount,rng.choice((300,600,900,1500)),act,rng.randrange(2),rng.choice((0,0,1))))
                live.append((u,oid)); oid+=1
            elif x<0.47:
                side=rng.randrange(2); trig=rng.choice((49000,49500,50500,51000))
                ops.append(s(u,side,49000 if side else 51000,rng.choice((300,600)),trig,1,rng.randrange(2))); live.append((u,oid)); oid+=1
            elif x<0.75:
                mark=max(1,mark+rng.choice((-3000,-1500,-500,-100,100,500,1500,3000))); ops.append(m(mark))
            elif x<0.9:
                ops.append(rng.choice((SCAN,SCAN,"sweep")))
            elif x<0.95 and live:
                who,o=rng.choice(live); ops.append(f"cancel {who} {o}"); live.remove((who,o))
            else:
                ops.append(f"clock {30+k+len(ops)} {rng.randrange(3)}")
        ops.append("sweep")
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
