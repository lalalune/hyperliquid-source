"""Sequences of vaults with linked orders and trigger orders."""
import random
from vault_scenarios import USD,cash,create,move,take_all,pay,modify,at
from market_scenarios import scenario,mark,isolated,mode,bought,sold,buy,sell,lots,BASE,QUOTES,START,AFTER
from markets import MARKETS

def exit_(user,asset,side,px,n): return f"exit\t{user}\t{asset}\t{side}\t{px}\t{n}"
def trigger(user,asset,side,px,n,reached,kind,reduce=1): return f"trigger\t{user}\t{asset}\t{side}\t{px}\t{n}\t{reached}\t{kind}\t{reduce}"
def peers(user,asset,a,b): return f"peers\t{user}\t{asset}\t{a}\t{b}"
def children(user,asset,parent,*ids): return f"children\t{user}\t{asset}\t{parent}\t"+",".join(map(str,ids))
# The quotes take the IDs 100 to 105, so the vault's first order is 106.
A,B,C,D,E,F=range(106,112)
OPEN=START+QUOTES
def bids(asset,*values):
    """Bids of the vault below the market, 1% apart, worth `values` USD."""
    px=MARKETS[asset][0]; return [buy("v0",asset,px-px//100*(i+1),lots(asset,v)) for i,v in enumerate(values)]

def directed():
    # The order that the withdrawal takes first is a parent: its children go with it.
    yield scenario("parent",OPEN+[mode("v0",0,1,2),*bids(0,300,900,900,500),children("v0",0,A,B,C),at(60),move("a1",-400*USD)]+AFTER,BASE)
    # The children come first in the order of values, and leave their parent.
    yield scenario("child",OPEN+[mode("v0",0,1,2),*bids(0,900,300,300,900),children("v0",0,A,B,C),at(60),move("a1",-300*USD),move("a2",-1),
        at(61),move("b0",-300*USD)]+AFTER,BASE)
    yield scenario("chain",OPEN+[mode("v0",0,1,2),*bids(0,300,400,500,1_200),children("v0",0,A,B),children("v0",0,B,C),children("v0",0,C,D),
        at(60),move("a1",-100*USD)]+AFTER,BASE)
    # A peer stays.
    yield scenario("peers",OPEN+[mode("v0",0,1,2),*bids(0,400,900,900,400),peers("v0",0,A,B),peers("v0",0,C,D),at(60),move("a1",-350*USD)]+AFTER,BASE)
    # A parent with its two exits, as a group of orders makes them. A reduce-only order reserves nothing.
    for name,first,third in (("bracket",300,900),("bracket_large",900,300)):
        yield scenario(name,OPEN+[mode("v0",0,1,2),bought(0,600),*bids(0,first),exit_("v0",0,1,52_000,lots(0,300)),exit_("v0",0,1,53_000,lots(0,300)),
            children("v0",0,B,C,D),peers("v0",0,C,D),buy("v0",0,48_000,lots(0,third)),at(60),move("a1",-450*USD),at(61),move("b0",-300*USD)]+AFTER,BASE)
    # The close shrinks the position below the reduce-only orders.
    yield scenario("exits",OPEN+[modify("b0",2,1),bought(0,900),exit_("v0",0,1,52_000,lots(0,400)),exit_("v0",0,1,53_000,lots(0,450)),peers("v0",0,B,C),
        at(60),move("a1",-150*USD),at(61),take_all("a1"),at(62),move("b0",-500*USD)],BASE)
    # All other orders are cancelled and that is not enough, but reduce-only orders stay.
    yield scenario("exits_kept",OPEN+[mode("v0",0,1,2),bought(0,600),*bids(0,300,500),exit_("v0",0,1,52_000,lots(0,200)),exit_("v0",0,1,53_000,lots(0,150)),
        children("v0",0,D,C),at(60),take_all("a1"),at(61),move("b0",-700*USD)]+AFTER,BASE)
    # The close trades with own linked orders.
    yield scenario("own_peer",OPEN+[modify("b0",2,1),bought(0,900),buy("v0",0,49_990,lots(0,200)),buy("v0",0,49_000,lots(0,100)),peers("v0",0,B,C),
        at(60),move("a1",-150*USD)]+AFTER,BASE)
    yield scenario("own_parent",OPEN+[modify("b0",2,1),bought(0,900),buy("v0",0,49_990,lots(0,200)),buy("v0",0,49_000,lots(0,100)),children("v0",0,B,C),
        at(60),move("a1",-150*USD)]+AFTER,BASE)
    # The close fills linked orders of somebody else.
    yield scenario("other_peer",OPEN+[modify("b0",2,1),bought(0,900),buy("c2",0,49_990,lots(0,200)),buy("c2",0,49_000,lots(0,100)),sell("c2",0,53_000,lots(0,100)),
        peers("c2",0,B,C),children("c2",0,B,D),at(60),move("a1",-100*USD),at(61),move("a2",50*USD),at(62),take_all("a1")]+AFTER,BASE)
    # Trigger orders hold no margin.
    yield scenario("stored",OPEN+[mode("v0",0,1,2),*bids(0,400,900,900,300),trigger("v0",0,1,48_000,lots(0,300),48_500,1),
        trigger("v0",0,0,52_600,lots(0,300),52_500,0,0),at(60),move("a1",-350*USD)]+AFTER,BASE)
    yield scenario("stored_child",OPEN+[mode("v0",0,1,2),*bids(0,300,1_800),trigger("v0",0,1,48_000,lots(0,300),48_500,1),trigger("v0",0,1,52_000,lots(0,300),52_500,0),
        children("v0",0,A,C,D),peers("v0",0,C,D),at(60),move("a1",-100*USD)]+AFTER,BASE)
    yield scenario("stored_exits",OPEN+[modify("b0",2,1),bought(0,900),trigger("v0",0,1,48_000,lots(0,900),48_500,1),trigger("v0",0,1,52_000,lots(0,900),52_500,0),
        peers("v0",0,B,C),at(60),move("a1",-150*USD),at(61),take_all("a1"),at(62),take_all("b0")],BASE)
    # Links in three markets.
    yield scenario("markets",OPEN+[mode("v0",0,1,2),isolated("v0",1,4),mode("v0",2,1,2),*bids(0,400,300),*bids(1,200,400),*bids(2,200,300),
        children("v0",0,A,B),peers("v0",1,C,D),children("v0",2,F,E),bought(0,500),sold(1,400),at(60),move("a1",-430*USD),at(61),move("b0",-300*USD),
        at(62),take_all("a1"),at(63),move("b0",-200*USD)],BASE)

def random_ones(count=40):
    for seed in range(count):
        g=random.Random(0x23cdb30+seed); now=30; ops=list(OPEN); reach=1+seed%2*2
        if g.random()<.5: ops.append(modify("b0",2,1))
        ops+=[mode("v0",i,int(g.random()<.7),g.randrange(1,4)) for i in range(reach)]
        for _ in range(30):
            now+=g.choice([1,2,25]); ops.append(at(now)); k=g.random(); who=g.choice(["a1","a2","b0"]); i=g.randrange(reach); px=MARKETS[i][0]
            if k<.45:
                side=g.randrange(2); user=g.choice(["v0"]*5+["c2"]); far=g.choice([0,1,2,3])
                make=exit_ if g.random()<.2 else lambda *a: f"order\t"+"\t".join(map(str,a))+"\t2"
                away=px//2000 if far==0 else px//100*far
                ops.append(make(user,i,side,px+away*(1 if side else -1),lots(i,g.randrange(50,350))))
            elif k<.6: ops.append(f"group\t{g.choice(['v0']*5+['c2'])}\t{i}\t{g.choice(['peers','first','last','bracket'])}")
            elif k<.66: ops.append(g.choice([bought,sold])(i,g.randrange(50,600)))
            elif k<.69: ops.append(mark(i,g.randrange(px*98//100,px*102//100)))
            elif k<.74: ops.append(move(who,g.randrange(5*USD,200*USD)))
            elif k<.93: ops.append(move(who,-g.randrange(100*USD,500*USD)))
            elif k<.97: ops.append(take_all(who))
            else: ops.append(pay(g.randrange(10*USD,80*USD)))
        yield scenario(f"random_{seed}",ops,BASE,cap=g.choice([3,10,20]))

def all_scenarios(): return list(directed())+list(random_ones())
