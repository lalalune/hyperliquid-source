"""Sequences of vaults with isolated positions and three markets."""
import random
from vault_scenarios import USD,ROUTES,cash,create,move,take_all,pay,modify,at
from markets import MARKETS

def scenario(name,ops,accounts,price="3ff0000000000000",cap=10,routes=ROUTES): return name,accounts,price,cap,routes,ops
def order(user,asset,side,px,lots,tif=2): return f"order\t{user}\t{asset}\t{side}\t{px}\t{lots}\t{tif}"
def buy(user,asset,px,lots,tif=2): return order(user,asset,0,px,lots,tif)
def sell(user,asset,px,lots,tif=2): return order(user,asset,1,px,lots,tif)
def mark(asset,px): return f"mark\t{asset}\t{px}"
def mode(user,asset,cross,leverage): return f"leverage\t{user}\t{asset}\t{cross}\t{leverage}"
def isolated(user,asset,leverage): return mode(user,asset,0,leverage)
def margin(user,asset,usd): return f"margin\t{user}\t{asset}\t{usd}"
BASE=cash(_a1=1_000*USD,_a2=1_000*USD,_b0=12_000*USD,_c1=300_000*USD,_c2=300_000*USD)
QUOTES=[v for i,(px,_) in enumerate(MARKETS) for v in (sell("c1",i,px+px//1000,5*10**9//px*3),buy("c1",i,px-px//1000,5*10**9//px*3))]
START=[at(25),create(usd=1_000*USD),at(30),move("a1",500*USD)]
AFTER=[at(61),take_all("a1"),at(62),pay(100*USD),pay(0)]
def lots(asset,usd): return usd*USD//MARKETS[asset][0]
def bought(asset,usd,user="v0"): px=MARKETS[asset][0]; return buy(user,asset,px+px//1000,lots(asset,usd))
def sold(asset,usd,user="v0"): px=MARKETS[asset][0]; return sell(user,asset,px-px//1000,lots(asset,usd))

def directed():
    # Every kind of vault action, with two depositors and a position in each market.
    yield scenario("lifecycle",START+[at(31),move("a2",300*USD),modify("b0",2,1)]+QUOTES+[isolated("v0",0,5),bought(0,900),margin("v0",0,40*USD),
        sold(1,600),buy("v0",1,1_900,lots(1,2_000)),bought(2,300),mark(0,51_000),at(60),move("a1",-100*USD),at(61),pay(80*USD),mark(1,2_020),
        at(62),take_all("a2"),at(63),take_all("a1"),at(64),move("b0",-500*USD),pay(0),at(65),move("a2",100*USD),modify("b0",0,0),at(66),move("a1",50*USD)],BASE)
    # Free margin pays. The position and its balance count in the value only.
    yield scenario("isolated",START+QUOTES+[isolated("v0",0,5),bought(0,2_000),margin("v0",0,20*USD),margin("v0",0,-10*USD),
        at(60),move("a1",-100*USD)]+AFTER,BASE)
    # Profit and loss of an isolated position, up to a value below zero.
    for name,px in (("isolated_up",56_789),("isolated_down",45_000),("isolated_below_zero",30_000)):
        yield scenario(name,START+QUOTES+[isolated("v0",0,5),bought(0,2_000),mark(0,px),at(60),move("a1",-100*USD),at(31+30),move("a2",50*USD)]+AFTER,BASE)
    yield scenario("isolated_short",START+QUOTES+[isolated("v0",0,3),sold(0,1_500),mark(0,53_000),at(60),move("a1",-100*USD)]+AFTER,BASE)
    # The margin in the position is not free: orders leave, then the position shrinks.
    yield scenario("isolated_shortfall",START+QUOTES+[isolated("v0",0,2),bought(0,2_600),at(60),move("a1",-150*USD),at(61),take_all("a1"),
        at(62),move("a2",100*USD),at(63),pay(50*USD),at(90),take_all("a2"),margin("v0",0,-100*USD),take_all("b0")],BASE)
    yield scenario("isolated_orders",START+QUOTES+[isolated("v0",0,2),bought(0,1_000),buy("v0",0,49_000,lots(0,800)),sell("v0",0,52_000,lots(0,500)),
        sell("v0",0,53_000,lots(0,700)),at(60),move("a1",-400*USD)]+AFTER,BASE)
    # The flag closes the same part of an isolated position.
    for name,trade in (("isolated_flag_long",bought),("isolated_flag_short",sold)):
        yield scenario(name,START+[modify("b0",2,1)]+QUOTES+[isolated("v0",0,4),trade(0,2_400),margin("v0",0,30*USD),at(60),move("a1",-100*USD),
            at(61),take_all("a1"),at(62),take_all("b0"),at(63),move("b0",-300*USD)],BASE,routes="06:3fd0000000000000")
    yield scenario("isolated_flag_loss",START+[modify("b0",2,1)]+QUOTES+[isolated("v0",0,5),bought(0,2_400),mark(0,41_000),at(60),move("a1",-100*USD)]+AFTER,BASE)
    # Three markets, one of them isolated, with orders in each.
    yield scenario("three",START+QUOTES+[isolated("v0",1,5),bought(0,1_000),sold(1,900),bought(2,800),at(60),move("a1",-150*USD)]+AFTER,BASE)
    yield scenario("three_flag",START+[modify("b0",2,1)]+QUOTES+[isolated("v0",1,5),bought(2,800),sold(1,900),bought(0,1_000),
        at(60),move("a1",-150*USD),at(61),take_all("a1"),at(62),take_all("b0")],BASE)
    yield scenario("three_orders",START+QUOTES+[isolated("v0",1,4),bought(0,1_000),sold(1,900),bought(2,800),
        buy("v0",2,29_000,lots(2,900)),sell("v0",2,31_000,lots(2,500)),buy("v0",1,1_900,lots(1,700)),sell("v0",1,2_100,lots(1,700)),
        buy("v0",0,48_000,lots(0,700)),sell("v0",0,52_000,lots(0,700)),buy("v0",0,48_000,lots(0,700)),
        at(60),move("a1",-430*USD),at(61),take_all("a1"),at(62),move("b0",-600*USD)],BASE)
    # Orders of one value in three markets.
    yield scenario("three_ties",START+QUOTES+[mode("v0",2,1,3),buy("v0",2,20_000,30_000),buy("v0",1,1_500,400_000),buy("v0",0,40_000,15_000),
        buy("v0",0,30_000,20_000),sell("v0",2,40_000,15_000),at(60),move("a1",-450*USD),at(61),take_all("a1"),at(62),move("b0",-800*USD)],BASE)
    # One market has no other side, so only the others close.
    yield scenario("three_one_side",START+[modify("b0",2,1)]+QUOTES[:1]+QUOTES[2:]+[isolated("v0",0,4),bought(0,1_000),bought(1,1_000),bought(2,1_000),
        at(60),move("a1",-250*USD)]+AFTER,BASE)
    yield scenario("three_closed",START+QUOTES+[isolated("v0",1,3),bought(0,500),bought(1,500),at(60),pay(0),sold(0,500),pay(0),sold(1,500),
        at(61),pay(100*USD),pay(0),at(62),take_all("a1"),bought(0,500),isolated("v0",0,2)],BASE)
    # The leverage of cross positions and orders, and the cap of the DEX.
    for cap in (1,4):
        yield scenario(f"cap_{cap}",START+QUOTES+[mode("v0",0,1,3),isolated("v0",1,10),bought(0,900),bought(1,900),margin("v0",1,50*USD),
            margin("v0",1,-60*USD),mode("v0",1,0,2),mode("v0",0,1,20),at(60),move("a1",-200*USD)]+AFTER,BASE,cap=cap)

def random_ones(count=30):
    for seed in range(count):
        g=random.Random(0x25bfd90+seed); now=30; ops=START+QUOTES
        if g.random()<.6: ops=ops+[modify("b0",2,1)]
        for i in range(3):
            if g.random()<.6: ops=ops+[mode("v0",i,int(g.random()<.3),g.randrange(1,12))]
        for _ in range(18):
            now+=g.choice([1,2,25]); ops=ops+[at(now)]; k=g.random(); who=g.choice(["a1","a2","b0"]); i=g.randrange(3); px=MARKETS[i][0]
            if k<.33: ops.append(g.choice([bought,sold])(i,g.randrange(50,900)))
            elif k<.43: side=g.randrange(2); ops.append(order("v0",i,side,px+(px//100)*g.randrange(1,5)*(1 if side else -1),lots(i,g.randrange(100,1_500))))
            elif k<.53: ops.append(mark(i,g.randrange(px*98//100,px*102//100)))
            elif k<.6: ops.append(margin("v0",i,g.randrange(-60*USD,60*USD)))
            elif k<.63: ops.append(mode("v0",i,g.randrange(2),g.randrange(1,26)))
            elif k<.71: ops.append(move(who,g.randrange(5*USD,200*USD)))
            elif k<.88: ops.append(move(who,-g.randrange(5*USD,200*USD)))
            elif k<.94: ops.append(take_all(who))
            else: ops.append(pay(g.randrange(10*USD,80*USD)))
        yield scenario(f"random_{seed}",ops,BASE,cap=g.choice([3,10,20]))

def all_scenarios(): return list(directed())+list(random_ones())
