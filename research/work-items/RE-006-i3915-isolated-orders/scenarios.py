"""Operation sequences for orders on an isolated position (replay_isolated.py)."""
import random
import trailing_scenarios as ts
p,t,a,C1=ts.p,ts.t,ts.a,ts.C1


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",always=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {always}"


def lev(u,n,mode="i"): return f"leverage {u} {mode} {n}"
def margin(u,n): return f"margin {u} {n}"
def mark(px): return f"mark {px}"
def seen(px): return f"seen {px}"
def hold(u,size,n,cash): return f"hold {u} {size} {n} {cash}"
def trig(u,side,px,lots,at,market,ro=0): return p(u,side,px,lots,f"t{at}/{market}/1",ro)


E10,OFF="builder E 10 -","builder -"


def long(n,lots,user="A",px=50000): return [lev(user,n),p("B",1,px,lots),p(user,0,px,lots)]
def short(n,lots,user="A",px=50000): return [lev(user,n),p("B",0,px,lots),p(user,1,px,lots)]


def directed():
    yield "taker","AB",long(5,600)+[p("B",1,50100,400),p("A",0,50100,400),p("B",0,49990,1500),p("A",1,49990,200),p("A",1,49990,800)]
    yield "taker_short","AB",short(5,600)+[p("B",0,49900,400),p("A",1,49900,400),p("B",1,50010,1500),p("A",0,50010,200),p("A",0,50010,800)]
    yield "maker","AB",[lev("A",5),p("A",1,50000,600),p("B",0,50000,600),p("A",0,49990,900),p("B",1,49990,500),p("B",1,49990,400)]
    yield "both","AB",[lev("A",5),lev("B",20),p("A",1,50000,600),p("B",0,50000,600),p("A",0,50010,900),p("B",1,50010,900),p("A",1,50000,300),p("B",0,50000,300)]
    yield "flip","AB",long(10,600)+[p("B",0,49900,2000),p("A",1,49900,1500),p("B",1,50000,2000),p("A",0,50000,1700)]
    yield "flip_maker","AB",long(10,600)+[p("A",1,50050,1500),p("B",0,50050,600),p("B",0,50050,900)]
    yield "builder","AB",[E10]+long(5,600)+[p("B",0,49990,900),p("A",1,49990,900),OFF]
    yield "protected","APQ",[lev("P",5),lev("Q",3),p("P",1,50000,600),p("A",0,50000,600),p("Q",0,49990,900),p("P",1,49990,900),p("A",1,50000,300),p("P",0,50000,1500)]
    yield "gates","AB",[lev("A",26),lev("A",25),lev("A",5,"c"),lev("A",5),margin("A",1000),p("B",1,50000,600),p("A",0,50000,600),lev("A",5,"c"),lev("A",10),
                        lev("A",1),margin("A",0),margin("A",3000000),margin("A",-2000000),margin("A",-9000000),margin("B",1000000),margin("C",1),lev("C",3)]
    yield "margin_close","AB",long(5,600)+[margin("A",10000000),p("B",0,49990,900),p("A",1,49990,300),margin("A",-4000000),p("A",1,49990,300)]
    yield "leverage_orders","AB",[lev("A",5),p("A",0,49990,1000),p("A",1,50100,1000),lev("A",2),lev("A",20),p("B",1,49990,400),lev("A",25),p("B",0,50100,1000),"cancel A 100"]
    for n in (1,5,25):
        for name,px in (("",50000),("_high",50400),("_low",49600)):
            yield f"capacity_{n}{name}","AB",["cash B 90000000000",lev("A",n),p("B",1,px,300000),p("A",0,px,60000),p("A",0,px,60000)]
            yield f"capacity_short_{n}{name}","AB",["cash B 90000000000",lev("A",n),p("B",0,px,300000),p("A",1,px,60000),p("A",1,px,60000)]
        yield f"rest_{n}","AB",[lev("A",n),p("A",0,49000,1900*n),p("A",0,48900,200),p("A",1,51000,1900*n),p("A",0,48800,300),p("A",1,51100,300)]
        yield f"rest_position_{n}","AB",long(n,600)+[p("A",1,50100,600),p("A",1,50200,1900*n),p("A",1,50300,300),p("A",0,49900,1000*n),p("A",0,49800,1000*n)]
        yield f"maker_capacity_{n}","ABC",["cash B 90000000000",lev("A",n),p("A",0,49000,1900*n),"cash A 30000000",p("C",0,48990,900),p("B",1,48990,2500*n)]
    # A position at a loss, closed at, below and far below the asset price.
    for n,lots in ((25,5000),(5,5000)):
        steps=(49100,48900,48300,47900) if n==25 else (44000,41000,40400,39900)
        for px in steps:
            for cut in (0,300,2000):
                yield f"loss_{n}_{px}_{cut}","AB",["cash B 90000000000"]+long(n,lots)+[mark(px),seen(px),p("B",0,px-cut,9000),p("A",1,px-cut,1000),p("A",1,px-cut,lots)]
                up=100000-px
                yield f"loss_short_{n}_{up}_{cut}","AB",["cash B 90000000000"]+short(n,lots)+[mark(up),seen(up),p("B",1,up+cut,9000),p("A",0,up+cut,1000),p("A",0,up+cut,lots)]
            yield f"loss_maker_{n}_{px}","AB",["cash B 90000000000"]+long(n,lots)+[p("A",1,px-100,900,2),p("A",1,50010,4000,2),mark(px),seen(px),p("B",0,50010,9000)]
    # The other market takes part through its cross margin at the lower of its leverage and the byte +0x509.
    for size,n,cash in ((2000,10,30000000),(2000,3,40000000),(-2000,10,110000000),(-2000,20,125000000),(9000,10,-400000000),(600,5,-29000000)):
        yield f"hold_{size}_{n}","AB",["cash B 90000000000",hold("A",size,n,cash),lev("A",10),p("B",1,50000,90000),p("A",0,50000,20000),p("A",0,49990,20000),p("B",0,49980,90000),p("A",1,49980,300)]
        yield f"hold_cross_{size}_{n}","AB",["cash B 90000000000",hold("A",size,n,cash),lev("A",10,"c"),p("B",1,50000,90000),p("A",0,50000,20000),p("A",0,49990,20000),p("B",0,49980,90000),p("A",1,49980,300)]
        yield f"hold_limit_{size}_{n}","AB",["cash B 90000000000",hold("A",size,n,cash),lev("A",10),p("B",1,50000,90000),p("A",0,50000,40000),p("A",0,50000,40000),
                                             p("B",0,49950,90000),p("A",1,49950,60000),p("A",1,49950,9000)]
    # A closing order larger than the position, limited by the margin for the rest.
    for n in (3,10):
        for px in (50000,49400,51000):
            yield f"flip_limit_{n}_{px}","AB",["cash B 90000000000"]+long(n,5000)+[mark(px),seen(px),"cash A 20000000",p("B",0,px-50,90000),p("A",1,px-50,90000),p("B",1,px,90000),p("A",0,px,90000)]
            yield f"flip_limit_maker_{n}_{px}","AB",["cash B 90000000000"]+long(n,5000)+["cash A 90000000",p("A",1,50050,9000),"cash A 5000000",mark(px),seen(px),p("B",0,50050,90000)]
    # The position alone cannot carry the loss of the trade, the account could, and the reverse.
    for px,cut in ((48600,250),(48600,600),(48200,30),(48200,200)):
        for cash in (200000000,0,-3000000):
            yield f"alone_{px}_{cut}_{cash}","AB",["cash B 90000000000"]+long(25,5000)+[f"cash A {cash}",mark(px),seen(px),p("B",0,px-cut,90000),p("A",1,px-cut,4000),p("A",1,px-cut,9000)]
    yield "hold_late","AB",long(10,600)+[hold("A",2000,10,30000000),p("A",0,49990,900),p("B",0,49980,2000),p("A",1,49980,900),p("A",1,49980,900)]
    # A market with isolated margin only (byte +0x1c of its row).
    for flag in (1,2):
        yield f"only_{flag}","AB",[f"only {flag}",p("A",1,50000,600),p("B",0,50000,600),lev("A",5,"c"),margin("A",1000000),margin("A",-500000),p("B",1,49990,900),p("A",0,49990,900),lev("A",10)]
    yield "reduce","AB",long(5,600)+[p("A",1,50100,900,2,1),p("A",1,50200,300,2,1),p("B",0,50100,400),p("B",0,49990,900),p("A",1,49990,300,1,1),p("A",1,49990,300,1,1)]
    yield "trigger","AB",long(5,600)+[p("B",0,49900,2000),trig("A",1,49000,300,49400,1),a("A",103),trig("A",1,48000,0,49400,1,1),a("A",105),trig("A",1,49000,900,49400,0),a("A",107)]
    yield "trigger_capacity","AB",["cash B 90000000000",lev("A",2),p("B",0,50000,90000),trig("A",1,49000,9000,49400,1),a("A",101)]
    # Too little margin for the first fill or to rest, on both kinds of position.
    for mode in "ci":
        yield f"trigger_short_{mode}","AB",["cash A 3000000",lev("A",2,mode),p("B",0,50000,900),trig("A",1,49500,2000,49700,0),a("A",101),
                                            trig("A",1,49500,2000,49700,1),a("A",102),trig("A",1,50100,2000,49700,0),a("A",103),t("A",0,1000,2000,"-",1),a("A",104)]
        yield f"trigger_limit_{mode}","AB",["tiers 1000000000 10 30000000 40000000",lev("A",20,mode),p("B",0,50000,700),trig("A",1,50100,900,49700,0),a("A",101),
                                            trig("A",1,49500,900,49700,0),a("A",102),p("B",0,50000,700),trig("A",1,49500,300,49700,1),a("A",104)]
        # A second tier from 100 USD, at 10x: the loss tests and the limits.
        T="tiers 100000000 10 3000000 0"
        for px in (48900,48300,47800,47200):
            yield f"tier_{mode}_{px}","AB",["cash B 90000000000",T,lev("A",20,mode),"cash A 12600000",p("B",1,50000,5000),p("A",0,50000,5000),mark(px),seen(px),
                                            p("B",0,px-100,9000),p("A",1,px-100,700),p("A",1,px-100,5000)]
        for limit in (90000000,150000000):
            yield f"tier_limit_{mode}_{limit}","AB",["cash B 90000000000",f"tiers 100000000 10 3000000 {limit}",lev("A",5,mode),p("B",1,50000,9000),p("A",0,50000,2500),
                                                     p("A",0,49900,900),p("A",0,49800,900),p("A",1,50100,2500),p("A",1,50200,900),p("B",0,50100,9000),"cash A 900000000",p("A",0,50000,2500),p("A",0,50000,2500)]
    yield "trailing","AB",long(5,600)+[p("B",0,49990,900),t("A",0,2000,300,"-",1),a("A",103),t("A",0,2000,900,"-",1),a("A",105)]
    yield "modify","AB",[lev("A",5),p("B",0,49990,900),p("A",1,50010,600),m("A",101,1,49990,500),m("A",102,1,50020,300,2,0,"-",1),m("A",103,0,49980,9900),m("A",103,0,49980,20000)]
    yield "self_trade","AB",[lev("A",5),p("A",1,50000,300),p("B",1,50000,300),p("A",0,50000,900),p("A",1,49990,300),p("B",1,49990,300)]


def randomised(count=36,seed=0x150):
    rng=random.Random(seed)
    for k in range(count):
        users="ABC"; ops=[]; live=[]; stored=[]; oid=100; px=50000
        isolated=set(users)
        for u in users:
            mode=rng.random()
            if mode<0.7: ops.append(lev(u,rng.choice((1,2,3,5,10,20,25))))
            elif mode<0.85: ops.append(lev(u,rng.choice((3,10,25)),"c")); isolated.discard(u)
        if k%4==0: ops.append(hold("A",rng.choice((-2000,-900,900,2000)),rng.choice((3,10,20)),rng.choice((20000000,60000000,130000000))))
        if k%9==8: ops.insert(0,"only %d"%rng.choice((1,2)))
        for _ in range(rng.choice((16,22,28))):
            q=rng.random(); u=rng.choice(users); size=rng.choice((300,500,900,2000,6000,15000))
            if q<0.55:
                side=rng.randrange(2); at=px+rng.choice((-200,-60,-10,0,0,10,60,200)); ro=int(rng.random()<0.12)
                ops.append(p(u,side,at,size,rng.choice((1,2,2,2)),ro)); live.append((u,oid)); oid+=1
            elif q<0.63:
                side=rng.randrange(2)
                ops.append(trig(u,side,px-500 if side else px+500,size,px-300 if side else px+300,rng.randrange(2))); stored.append((u,oid)); oid+=1
            elif q<0.71 and stored:
                ops.append(a(*stored.pop(rng.randrange(len(stored))))); oid+=1
            elif q<0.77 and live:
                u,o=live.pop(rng.randrange(len(live))); ops.append(f"cancel {u} {o}")
            elif q<0.85:
                px+=rng.choice((-900,-400,-150,150,400,900)); ops.append(mark(px))
            elif q<0.93 and u in isolated and (u!="A" or k%4): ops.append(margin(u,rng.choice((-3000000,-1000000,500000,2000000))))
            elif u in isolated: ops.append(lev(u,rng.choice((1,2,5,20,25)),"i"))
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
