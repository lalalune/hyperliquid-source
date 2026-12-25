"""Operation sequences for linked orders (replay_linked.py)."""
import random,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"RE-006-i3915-trailing-activation"))
import trailing_scenarios as ts
p,t,a,C1=ts.p,ts.t,ts.a,ts.C1
E10,E7F,OFF="builder E 10 -","builder E 7 F:40000","builder -"


def m(u,key,side,px,lots,tif=2,ro=0,cid="-",always=0):
    return f"modify {u} {key} {side} {px} {lots} {tif} {ro} {cid} {always}"


def peers(u,i,j): return f"peers {u} {i} {j}"
def kids(u,parent,*ids): return f"children {u} {parent} "+",".join(map(str,ids))


TP,SL="t51000/1/0","t49000/1/1"          # of a long position: sells
def bracket(u,first,side=1,lots=600,parent=None):
    """The stored take-profit and stop-loss orders <first> and <first>+1, and their links."""
    ops=[p(u,side,46000,lots,TP,1),p(u,side,46000,lots,SL,1),peers(u,first,first+1)]
    return ops+([kids(u,parent,first,first+1)] if parent is not None else [])


def directed():
    long=[p("B",1,50000,600),p("A",0,50000,600)]                     # A long 600, next order ID 102
    buy=p("B",0,49990,900)
    # One of two peers activates: the other goes.
    yield "peer_stop","AB",[*long,*bracket("A",102),buy,a("A",103),a("A",102)]
    yield "peer_partial","AB",[*long,*bracket("A",102),p("B",0,49990,300),a("A",103)]
    yield "peer_no_book","AB",[*long,*bracket("A",102),a("A",103)]
    yield "peer_refused","AB",[*long,p("B",0,40000,900),*bracket("A",103),a("A",104)]
    yield "peer_flat","AB",[p("B",0,49990,900),*bracket("A",101),a("A",102)]
    yield "peer_limit_rests","AB",[*long,p("A",1,50500,600,"t50400/0/0",1),p("A",1,46000,600,SL,1),peers("A",102,103),buy,a("A",102),
                                   p("B",0,50500,200),p("B",0,50500,400)]
    yield "peer_limit_cancel","AB",[*long,p("A",1,50500,600,"t50400/0/0",1),p("A",1,46000,600,SL,1),peers("A",102,103),buy,a("A",102),"cancel A 102",a("A",103)]
    yield "peer_then_other","AB",[*long,p("A",1,50500,600,"t50400/0/0",1),p("A",1,46000,600,SL,1),peers("A",102,103),buy,a("A",102),a("A",103)]
    yield "peer_cancel","AB",[*long,*bracket("A",102),"cancel A 102",buy,a("A",103)]
    yield "peer_closed_position","AB",[*long,*bracket("A",102),buy,p("A",1,49990,600)]
    yield "peer_reduced_position","AB",[*long,*bracket("A",102),buy,p("A",1,49990,300),a("A",103)]
    yield "peer_builder","AB",[*long,E10,p("A",1,46000,600,TP,1),E7F,p("A",1,46000,600,SL,1),OFF,peers("A",102,103),buy,a("A",103)]
    yield "peer_trailing","AB",[*long,t("A",0,2000,600,"-",1,1),p("A",1,46000,600,TP,1),peers("A",102,103),buy,a("A",102)]
    yield "peer_trailing_other","AB",[*long,t("A",0,2000,600,"-",1,1),p("A",1,46000,600,TP,1),peers("A",102,103),buy,a("A",103)]
    # What an activation without a fill does to the peer.
    yield "peer_minimum","AB",[*long,p("A",1,46000,100,TP),p("A",1,46000,600,SL,1),peers("A",102,103),buy,a("A",102),a("A",103)]
    yield "peer_self_trade","AB",[*long,*bracket("A",102),p("B",0,49980,900),p("A",0,49990,600),a("A",103)]
    yield "peer_own_book","AB",[*long,p("A",1,46000,600,TP,1),p("A",0,49990,600),peers("A",102,103),p("B",0,49980,900),a("A",102)]
    big="t50400/0/0"
    yield "peer_reserve","AB",[p("A",1,50500,60000,big),p("A",1,46000,600,SL),peers("A",100,101),buy,a("A",100)]
    yield "peer_reserve_filled","AB",[p("A",1,49990,60000,big),p("A",1,46000,600,SL),peers("A",100,101),p("B",0,49990,900),a("A",100)]
    yield "peer_reserve_children","AB",[p("A",1,49990,60000,big),p("A",1,46000,600,SL),peers("A",100,101),p("A",0,47000,300),kids("A",100,102),p("B",0,49990,900),a("A",100)]
    yield "peer_reserve_maker","AB",[p("A",1,49990,60000,big),p("A",0,49990,600),peers("A",100,101),p("B",0,49990,900),a("A",100)]
    yield "peer_cap","AB",[p("A",1,50500,600,big),p("A",1,46000,600,SL),peers("A",100,101),buy,"opened A 1000",a("A",100)]
    yield "peer_cap_filled","AB",[p("A",1,49990,1200,big),p("A",1,46000,600,SL),peers("A",100,101),buy,"opened A 1000",a("A",100)]
    for n in (999,1001,1100,9000):
        yield f"cap_{n}","AB",[p("A",1,50500,600,big),buy,f"opened A {n}",a("A",100)]
    for n in (999,1000,1001):
        yield f"cap_reduce_{n}","AB",[*long,p("A",1,50500,600,big,1),buy,f"opened A {n}",a("A",102)]
        yield f"cap_place_{n}","AB",[p("A",1,50600,600),f"opened A {n}",p("A",1,50500,600)]
    yield "peer_own_maker","AB",[p("A",0,49990,300),p("A",1,49000,900,"t49500/0/1"),peers("A",100,101),p("B",0,49980,300),a("A",101),"cancel A 101"]
    yield "peer_own_maker_rests","AB",[p("A",0,49990,300),p("A",1,49990,900,"t49500/0/1"),peers("A",100,101),p("B",0,50000,300),a("A",101),"cancel A 101"]
    yield "parent_own_maker_rests","AB",[p("A",0,49990,300),p("A",1,49990,900,"t49500/0/1",0,C1),kids("A",100,101),p("B",0,50000,300),a("A",101),"cancel A 101"]
    yield "stored_parent_resting_child","AB",[*long,p("A",1,46000,600,SL,1),p("A",0,47000,300),kids("A",102,103),p("B",0,49990,900),p("A",1,49990,600)]
    yield "cap_below","AB",[p("A",1,50500,600,big),buy,"opened A 1000",a("A",100)]
    yield "peer_both_full","AB",[*long,*bracket("A",102),p("B",0,49990,600),a("A",103)]
    yield "peer_client","AB",[*long,p("A",1,50500,600,big,1,C1),p("A",1,46000,600,SL,1),peers("A",102,103),buy,a("A",102),"cancel A 102"]
    yield "peer_missing","AB",[*long,*bracket("A",102),buy,"cancel A 102",peers("A",102,103),a("A",103)]
    # Two resting peers.
    rest=[p("A",1,50010,300),p("A",1,50020,300),peers("A",100,101)]
    yield "resting_fill","AB",[*rest,p("B",0,50010,300)]
    yield "resting_partial","AB",[*rest,p("B",0,50010,200),p("B",0,50020,250)]
    yield "resting_both","AB",[*rest,p("B",0,50020,600)]
    yield "resting_both_partial","AB",[*rest,p("B",0,50020,500),p("B",0,50030,300)]
    yield "resting_self","AB",[*rest,p("A",0,50010,300)]
    yield "resting_cancel","AB",[*rest,"cancel A 100",p("B",0,50020,300)]
    # A parent waits for its fill; its children wait for the parent.
    group=[p("A",0,50000,600),*bracket("A",101,parent=100)]
    sell=p("B",1,50000,600)
    yield "parent_fills","AB",[*group,p("B",1,50000,200),p("B",1,50000,400),buy,a("A",102)]
    yield "parent_waits","AB",[*group,"mark 48000","scan",a("A",102),"mark 52000","scan",a("A",101)]
    yield "parent_waits_bid","AB",[*group,p("B",1,50040,300),"mark 48000","scan",a("A",102)]
    yield "parent_partial_child","AB",[*group,p("B",1,50000,200),"mark 48000",p("B",1,50040,300),"scan",a("A",102)]
    yield "parent_partial_cancel","AB",[*group,p("B",1,50000,200),"cancel A 100",buy]
    yield "parent_cancel","AB",[*group,"cancel A 101","cancel A 100"]
    yield "parent_self_trade","AB",[*group,p("A",1,50000,300)]
    yield "parent_flat","ABC",[*group,p("B",1,50000,600),p("C",0,49990,600),p("A",1,49990,600)]
    yield "parent_with_position","ABC",[p("B",1,50000,300),p("A",0,50000,300),p("A",0,49980,600),*bracket("A",103,parent=102),p("C",0,49990,300),p("A",1,49990,300),p("B",1,49980,600)]
    yield "parent_builder","AB",[E10,p("A",0,50000,600),E7F,*bracket("A",101,parent=100),OFF,p("B",1,50000,600),buy,a("A",101),a("A",102)]
    yield "parent_client","AB",[p("A",0,50000,600,2,0,C1),*bracket("A",101,parent=100),p("B",1,50000,600)]
    # A stored parent.
    entry=[p("A",0,50010,600,"t50100/0/1"),*bracket("A",101,parent=100)]
    yield "trigger_parent_rests","AB",[*entry,p("B",1,50040,300),a("A",100),p("B",1,50010,600),buy,a("A",102)]
    yield "trigger_parent_fills","AB",[*entry,p("B",1,50010,600),a("A",100),buy,a("A",102)]
    yield "trigger_parent_partial","AB",[*entry,p("B",1,50010,300),a("A",100),p("B",1,50010,300)]
    yield "trigger_parent_refused","AB",[*entry,p("B",1,62000,600),a("A",100),"cancel A 100"]
    yield "trigger_parent_market","AB",[p("A",0,50010,600,"t50100/1/1"),*bracket("A",101,parent=100),p("B",1,50010,200),a("A",100)]
    yield "trigger_parent_small","AB",[p("A",0,1000,100,"t1000/0/0"),*bracket("A",101,parent=100),a("A",100)]
    yield "trigger_parent_reduce","AB",[p("A",0,50010,600,"t50100/0/1",1),*bracket("A",101,parent=100),p("B",1,50040,300),a("A",100),"cancel A 101"]
    yield "trigger_parent_cancel","AB",[*entry,"cancel A 100"]
    own=[p("A",0,49990,600),p("A",1,49990,600,"t49500/1/1"),kids("A",101,100)]
    yield "trigger_parent_own_child","AB",[*own,p("B",0,49980,900),a("A",101)]
    yield "trigger_parent_own_child_rest","AB",[*own,a("A",101)]
    yield "trigger_parent_own_child_limit","AB",[p("A",0,49990,600),p("A",1,49990,600,"t49500/0/1"),kids("A",101,100),p("A",0,47000,300),kids("A",101,102),a("A",101),"cancel A 101"]
    # Children of children, and orders of another user.
    yield "grandchild","AB",[*group,p("A",0,47000,300),kids("A",102,103),"cancel A 100"]
    yield "grandchild_fill","AB",[*group,p("A",0,47000,300),kids("A",102,103),sell]
    yield "resting_children","AB",[p("A",0,50000,300),p("A",0,49000,300),p("A",0,48000,300),kids("A",100,101,102),p("B",1,50000,300)]
    yield "resting_children_self","AB",[p("A",0,50000,300),p("A",0,49000,300),p("A",0,48000,300),kids("A",100,101,102),p("A",1,50000,300)]
    yield "resting_children_sweep","AB",[p("A",0,50000,300),p("A",0,49990,300),p("A",0,49980,300),kids("A",100,101,102),peers("A",101,102),p("B",1,49980,900)]
    yield "other_user","AB",[p("A",0,50000,300),p("B",0,49990,300),peers("A",100,101),kids("A",100,101),p("B",1,50000,300)]
    # A peer that is a parent, and a parent that is a peer.
    yield "peer_with_child","AB",[*long,*bracket("A",102),p("A",0,47000,300),kids("A",102,104),buy,a("A",103)]
    # `modify` of each member of a group, with builders.
    yield "modify_parent","AB",[E10,p("A",0,50000,600),OFF,*bracket("A",101,parent=100),m("A",100,0,49990,500),p("B",1,49990,500)]
    yield "modify_parent_fills","AB",[E10,p("A",0,49900,600),OFF,*bracket("A",101,parent=100),p("B",1,50000,600),m("A",100,0,50000,600,2,0,"-",1),"cancel A 101"]
    yield "modify_parent_partial","AB",[E10,p("A",0,49900,600),OFF,*bracket("A",101,parent=100),p("B",1,50000,200),m("A",100,0,50000,600,2,0,"-",1),"cancel A 104"]
    yield "modify_parent_refused","AB",[p("A",0,49900,600),*bracket("A",101,parent=100),m("A",100,0,1000,1)]
    yield "modify_parent_crosses","AB",[p("A",0,49900,600),*bracket("A",101,parent=100),p("B",1,50000,200),m("A",100,0,50000,600)]
    yield "modify_child","AB",[*group[:1],E7F,*group[1:],m("A",101,1,46000,600,"t51500/1/0",1),m("A",102,1,46000,600,"t49200/1/1",1),p("B",1,50000,600)]
    yield "modify_child_limit","AB",[*group,m("A",101,1,50500,600,2,1,"-",1)]
    yield "modify_peer","AB",[*long,E7F,*bracket("A",102),m("A",102,1,46000,600,"t51500/1/0",1),buy,a("A",103)]
    yield "modify_peer_limit","AB",[*long,*bracket("A",102),m("A",102,1,50500,600,2,1,"-",1),buy,a("A",103)]
    yield "modify_peer_resting","AB",[*rest,m("A",100,1,50015,300),p("B",0,50015,300)]
    yield "modify_peer_fills","AB",[*rest,buy,m("A",100,1,49990,300,2,0,"-",1)]
    yield "modify_trigger_parent","AB",[*entry,m("A",100,0,50020,600,"t50200/0/1"),p("B",1,50040,300),a("A",103)]
    yield "modify_builder_child","AB",[*group[:1],E10,*group[1:],OFF,m("A",102,1,46000,600,"t49200/1/1",1),p("B",1,50000,600),buy,a("A",103)]


def randomised(count=60,seed=0x1147ed):
    """Groups as the order batch makes them (a parent with a pair, a pair on a
    position), resting groups, and calls that fill, cancel, replace or activate
    their members. An order ID that is gone answers as missing."""
    rng=random.Random(seed)
    for k in range(count):
        ops=[]; oid=100; live=[]; stored=[]
        def put(u,side,px,lots,tif=2,ro=0):
            nonlocal oid
            if rng.random()<0.25: ops.append(rng.choice((E10,E7F,OFF)))
            ops.append(p(u,side,px,lots,tif,ro)); (stored if isinstance(tif,str) else live).append((u,oid,side)); oid+=1
            return oid-1
        for px,side in ((49980,0),(50020,1)): put("B",side,px,rng.choice((900,1500)))
        for _ in range(rng.choice((8,12,16))):
            q=rng.random(); u=rng.choice("AAAB"); side=rng.randrange(2); near=(49990,50010)[side]
            if q<0.16:                                            # a parent with a pair, resting or waiting
                kind=rng.choice((2,2,"t50200/0/1","t49500/1/1")); ro=rng.randrange(2)
                first=put(u,side,rng.choice((near,50000,(50030,49970)[side])),rng.choice((300,600)),kind)
                pair=[put(u,1-side,(46000,54000)[side],rng.choice((300,600)),f"t{trig}/{rng.choice((1,1,0))}/{tp}",ro)
                      for trig,tp in (((51000,0),(49000,1)) if side==0 else ((49000,0),(51000,1)))]
                ops+=[kids(u,first,*pair)] if rng.random()<0.2 else [peers(u,*pair),kids(u,first,*pair)]
            elif q<0.28:                                          # a pair on its own
                pair=[put(u,side,rng.choice((near,(46000,54000)[1-side])),rng.choice((300,600,900)),f"t{trig}/{rng.randrange(2)}/{i}",rng.randrange(2))
                      for i,trig in enumerate((51000,49000))]
                ops.append(peers(u,*pair))
            elif q<0.36:                                          # resting orders, linked
                three=[put(u,side,near+d,300) for d in (0,(-10,10)[side],(-20,20)[side])]
                ops+=[kids(u,*three)] if rng.random()<0.5 else [peers(u,*three[1:]),kids(u,*three)]
            elif q<0.56: put(u,side,rng.choice((49980,50000,50020)),rng.choice((300,500,900)),rng.choice((1,2,2)))
            elif q<0.80 and stored:
                v,o,_=rng.choice(stored); ops.append(a(v,o))
            elif q<0.90 and live+stored:
                pool=rng.choice([v for v in (live,stored) if v]); v,o,s=rng.choice(pool)
                tif=f"t{rng.choice((49000,49500,50500,51000))}/{rng.randrange(2)}/{rng.randrange(2)}" if pool is stored else 2
                ops.append(m(v,o,s,rng.choice((49980,50000,50020)),rng.choice((1,300,500)),tif,rng.randrange(2),"-",rng.randrange(2)))
                pool.append((v,oid,s)); oid+=1
            elif live+stored:
                v,o,_=rng.choice(live+stored); ops.append(f"cancel {v} {o}")
        yield f"random_{k}","AB",ops


def all_scenarios():
    yield from directed()
    yield from randomised()
