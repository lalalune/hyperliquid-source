"""Operation sequences for orders with a builder fee (replay_builder.py)."""
import random
import trailing_scenarios as ts
p,t,a,C1=ts.p,ts.t,ts.a,ts.C1


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",always=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {always}"


def b(who="-",fee=0,shares="-"): return "builder -" if who=="-" else f"builder {who} {fee} {shares}"


E10=b("E",10); E7F=b("E",7,"F:40000"); F100=b("F",100); E1=b("E",1); E0=b("E",0); OFF=b()


def directed():
    yield "taker","AB",[p("B",1,50000,1000),E10,p("A",0,50000,400),F100,p("A",0,50000,400),E0,p("A",0,50000,200)]
    yield "maker","AB",[E10,p("B",1,50000,600),E7F,p("B",1,50010,600),OFF,p("A",0,50010,900),p("A",0,50010,300)]
    yield "both","AB",[E10,p("B",0,49990,600),E1,p("A",1,49990,400),"clock 40 0",E7F,p("A",1,49980,600)]
    yield "many_makers","ABCD",[E10,p("B",1,50000,300),F100,p("C",1,50000,300),OFF,p("D",1,50010,300),E7F,p("A",0,50010,1200)]
    yield "self_trade","AB",[E10,p("A",1,50000,300),OFF,p("B",1,50000,300),E1,p("A",0,50000,900)]
    yield "protected","APQ",[E10,p("P",1,50000,300),p("Q",1,50000,300),E7F,p("A",0,50000,400),p("P",1,50020,300),OFF,p("A",0,50020,300)]
    yield "reuse","AB",[E7F,p("A",1,50000,300),"cancel A 100",OFF,p("A",1,50000,300),p("B",0,50000,300),E10,p("B",0,49990,300,2,0,C1),
                        "cancel B 103",OFF,p("B",0,49990,300,2,0,C1)]
    yield "tifs","AB",[E10,p("B",1,50000,300,0),p("A",0,50000,300,0),p("A",0,50000,500,1),p("B",1,50000,300),p("A",0,52000,500,3),p("A",0,49000,300,1)]
    # modify: the replacement keeps the builder of the order it replaces.
    yield "modify","AB",[E10,p("A",1,50010,600),OFF,m("A",100,1,50020,500),p("B",0,50020,300),m("A",101,1,50030,300),"cancel A 103"]
    yield "modify_shares","AB",[E7F,p("A",1,50010,600),E1,m("A",100,1,50020,500),m("A",101,1,50020,500,2,0,"-",1),p("B",0,50020,300)]
    yield "modify_always","AB",[p("B",0,49990,900),E10,p("A",1,50010,600),m("A",101,1,49990,300,2,0,"-",1),m("A",999,1,50010,300,2,0,"-",1),
                                m("B",100,0,49980,300)]
    yield "modify_refused","AB",[p("B",0,49990,900),E10,p("A",1,50010,600),m("A",101,1,49990,600),p("A",1,50010,300),m("A",103,0,50010,300),
                                 m("B",103,1,50020,300),m("A",103,1,50020,300,1)]
    yield "modify_client","AB",[E10,p("A",1,50010,600,2,0,C1),OFF,m("A","c:"+C1,1,50020,500,2,0,C1),m("A","c:"+C1,1,50020,400),p("B",0,50020,300)]
    # Trigger orders keep it while stored, through modify, and pay it when activated.
    yield "trigger_market","AB",[p("B",0,49990,900),E7F,p("A",1,49000,300,"t49500/1/1"),OFF,m("A",101,1,49000,400,"t49400/1/1"),"clock 40 0",a("A",102)]
    yield "trigger_limit","AB",[p("B",1,50010,300),E10,p("A",0,50010,600,"t51000/0/0"),OFF,a("A",101),p("B",1,50010,200),m("A",101,0,50000,300)]
    yield "trigger_maker_too","AB",[E1,p("B",0,49990,300),F100,p("A",1,49000,300,"t49500/1/1"),a("A",101)]
    yield "trigger_from_limit","AB",[p("B",0,49990,300),E10,p("A",1,50010,300),OFF,m("A",101,1,49000,300,"t49500/1/1",0,"-",1),a("A",102)]
    yield "trigger_to_limit","AB",[p("B",0,49990,600),E10,p("A",1,49000,300,"t49500/1/1"),OFF,m("A",101,1,49990,300,2,0,"-",1),
                                   E7F,p("A",1,49000,300,"t49500/1/0"),m("A",103,1,50040,300,2,0,"-",1),"cancel A 104"]
    yield "trigger_cancel","AB",[E7F,p("A",1,49000,300,"t49500/1/1"),p("A",1,49000,300,"t49400/1/1",0,C1),"cancel A 100",a("A",100),a("A",101),
                                 OFF,p("A",1,49000,300,"t49300/1/1",0,C1)]
    yield "trigger_bad_price","AB",[E10,p("A",1,49000,300,"t495001/1/1"),p("A",1,49000,300,"t49500/1/1")]
    yield "trigger_reduce","AB",[p("B",1,50010,600),E10,p("A",0,50010,600),p("A",1,49000,0,"t49500/1/1",1),p("A",1,52000,900,"t51000/0/0",1),
                                 p("B",0,49990,900),a("A",102),a("A",103)]
    yield "trigger_position_closed","AB",[p("B",1,50010,600),p("A",0,50010,300),E10,p("A",1,49000,300,"t49500/1/1",1),p("B",0,49990,300),OFF,p("A",1,49990,300)]
    # A trailing order has no builder; its activation pays the makers' builders only.
    yield "trailing","AB",[E10,p("B",0,49990,300),t("A",0,2000,300,"-",1),a("A",101)]
    # The fee takes part in the margin test: 100_000_000 of cash at 25x.
    for fee in (0,10,100):
        who=b("E",fee)
        yield f"capacity_{fee}","ABCD",[p("B",1,50000,30000),p("C",1,50000,30000),who,p("A",0,50000,48000),p("A",0,50000,2000),p("A",0,49990,3000)]
        yield f"capacity_maker_{fee}","ABCD",[who,p("A",1,50000,39900),OFF,p("B",0,50000,30000),p("C",0,50000,30000),p("D",1,50000,300)]
        yield f"capacity_trigger_{fee}","ABCD",[p("B",0,50000,30000),p("C",0,50000,30000),who,p("A",1,49000,49500,"t49500/1/1"),a("A",102)]


def randomised(count=24,seed=0xb1115):
    rng=random.Random(seed); fees=(E10,E7F,F100,E1,E0,OFF,OFF)
    for k in range(count):
        users="ABC"; ops=[]; live=[]; stored=[]; oid=100
        for px,side in ((49990,0),(49980,0),(50010,1),(50020,1)):
            u=rng.choice("BC"); ops+=[rng.choice(fees),p(u,side,px,rng.choice((300,500,800)))]; live.append((u,oid,side)); oid+=1
        for _ in range(rng.choice((10,14,18))):
            q=rng.random(); u=rng.choice(users)
            if q<0.35:
                side=rng.randrange(2); px=rng.choice((49970,49990,50000,50010,50030))
                ops+=[rng.choice(fees),p(u,side,px,rng.choice((300,400,600)),rng.choice((1,2,2,2)))]; live.append((u,oid,side)); oid+=1
            elif q<0.55:
                side=rng.randrange(2); trig=rng.choice((49000,49500,50500,51000))
                ops+=[rng.choice(fees),p(u,side,rng.choice((49980,50000,50020)),rng.choice((300,500)),f"t{trig}/{rng.randrange(2)}/{rng.randrange(2)}")]
                stored.append((u,oid,side)); oid+=1
            elif q<0.75:
                pool=stored if stored and rng.random()<0.5 else live
                u,o,side=pool.pop(rng.randrange(len(pool))) if pool else (u,99,0)
                trigger=pool is stored
                tif=f"t{rng.choice((49000,49500,50500,51000))}/1/{rng.randrange(2)}" if trigger else 2
                if rng.random()<0.15: tif=2 if trigger else "t49500/1/1"
                always=rng.randrange(2); px=rng.choice((49980,50000,50020,50040))
                ops.append(m(u,o,side,px,rng.choice((300,500)),tif,0,"-",always))
                (stored if isinstance(tif,str) else live).append((u,oid,side)); oid+=1
            elif q<0.92 and stored:
                u,o,_=stored.pop(rng.randrange(len(stored))); ops.append(a(u,o))
            elif live:
                u,o,_=live.pop(rng.randrange(len(live))); ops.append(f"cancel {u} {o}")
        yield f"random_{k}",users,ops


def all_scenarios():
    yield from directed()
    yield from randomised()
