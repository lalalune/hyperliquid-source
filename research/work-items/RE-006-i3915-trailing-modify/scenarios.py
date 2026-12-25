"""Operation sequences: `modify` (0x555d440) naming a stored trailing order.
Formats of RE-006-i3915-trailing-activation (trail, best, activate, cancel,
place, clock) and RE-006-i3915-trigger-modify (modify). BOOK takes IDs 100..103."""
import random
import trailing_scenarios as ts
p,t,s,a,BOOK,C1=ts.p,ts.t,ts.s,ts.a,ts.BOOK,ts.C1


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",always=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {always}"


SL="t49500/1/1"; TP="t51000/0/0"


def directed():
    for name,trail in (("fraction_sell",t("A",0,2000,400,"-",1)),("price_sell",t("A",1,700,400,"-",1)),
                       ("waiting_sell",t("A",0,3000,400,51000,1))):
        yield name,"AB",BOOK+[trail,*(m("A",104,1,49000,300,k,0,"-",z) for k in (SL,TP) for z in (0,1)),
                              *(m("A",104,1,50050,300,k,0,"-",z) for k in range(5) for z in (0,1)),a("A",104)]
    for name,trail in (("fraction_buy",t("A",0,2000,400)),("price_buy",t("A",1,700,400)),("waiting_buy",t("A",0,3000,400,49000))):
        yield name,"AB",BOOK+[trail,*(m("A",104,0,49000,300,k,0,"-",z) for k in ("t50500/1/1","t49500/0/0",2) for z in (0,1)),
                              "cancel A 104",m("A",104,0,49000,300),m("A",104,0,49000,300,2,0,"-",1)]
    # Side, reduce-only, owner and conversion of the new order against the trailing one.
    yield "flags","AB",BOOK+[t("A",0,2000,400,"-",1),m("A",104,0,49000,300,SL),m("A",104,1,49000,300,SL,1),
                             m("B",104,1,49000,300,SL),m("B",104,1,50050,300,2,0,"-",1),m("A",104,1,50050,1),
                             m("A",104,1,10000,300),m("A",104,1,500501,300),m("A",104,1,49000,0,SL,1),m("A",104,1,49000,300,SL,0,C1)]
    yield "reduce_only","AB",BOOK+[p("A",0,50010,200),t("A",0,1000,300,"-",1,1),m("A",105,1,49000,300,SL,1),
                                   m("A",105,1,49000,300,SL,1,"-",1),m("A",105,1,50050,100,2,1,"-",1),a("A",105)]
    # A trailing order next to a trigger order and a limit order of the same user.
    yield "mixed","AB",BOOK+[s("A",1,49000,300,49500,1,1,0,C1),t("A",0,1000,300,"-",1),p("A",1,50090,300),
                             m("A",105,1,49000,200,SL,0,C1,1),m("A","c:"+C1,1,49000,200,"t49400/1/1"),
                             m("A",106,1,50080,200),m("A",105,1,50080,200),a("A",105),a("A",107)]
    # An activated trailing order that rests is an ordinary book order.
    yield "rested","AB",[p("B",0,49990,200),p("B",1,50010,300),t("A",0,1000,600,"-",1),a("A",102),
                         m("A",102,1,50050,300),m("A",103,1,50060,300),"cancel A 104"]
    yield "rested_always","AB",[p("B",0,49990,200),p("B",1,50010,300),t("A",1,200,600,"-",1),a("A",102),
                                m("A",102,1,49000,300,SL),m("A",102,1,49000,300,SL,0,"-",1),"cancel A 103"]


def randomised(count=20,seed=0x7a14):
    """Liquidity, then trailing orders, modifies that mostly name them, plus
    activations, cancels and clock steps. IDs are tracked by the generator only
    as far as it knows them: a refused operation can leave it ahead."""
    rng=random.Random(seed)
    for k in range(count):
        users="ABC"; ops=[]; trailing=[]; oid=100
        for px,side in ((49990,0),(49980,0),(50010,1),(50020,1)):
            ops.append(p(rng.choice("BC"),side,px,rng.choice((200,300,500)))); oid+=1
        for _ in range(rng.choice((10,14))):
            r=rng.random()
            if r<0.35 or not trailing:
                u=rng.choice(users); sell=rng.randrange(2); ro=int(rng.random()<0.2); mode=rng.randrange(2)
                ops.append(t(u,mode,rng.choice((1000,5000) if mode==0 else (100,500)),rng.choice((300,600)),rng.choice(("-","-",49500,50500)),sell,ro))
                trailing.append((u,oid,sell,ro)); oid+=1
            elif r<0.8:
                u,o,sell,ro=rng.choice(trailing); z=rng.randrange(2)
                if rng.random()<0.15: u=rng.choice(users)
                if rng.random()<0.15: sell^=1
                kind=rng.choice((2,0,1,3,f"t{rng.choice((49500,50500))}/{rng.randrange(2)}/{rng.randrange(2)}"))
                ops.append(m(u,o,sell,rng.choice((49000,49990,50030,50090)),rng.choice((300,500)),kind,ro,"-",z))
            elif r<0.93:
                u,o,_,_=trailing.pop(rng.randrange(len(trailing))); ops.append(a(u,o) if rng.random()<0.7 else f"cancel {u} {o}")
                if rng.random()<0.5: trailing.append((u,o,rng.randrange(2),0))
            else: ops.append(f"clock {30+k+len(ops)} {rng.randrange(3)}")
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
