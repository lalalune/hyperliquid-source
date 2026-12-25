"""Sequences in which vaults trade. Market makers quote on both sides of 50,000."""
import random
from vault_scenarios import USD,ROUTES,cash,create,move,take_all,pay,modify,at

def scenario(name,ops,accounts,price="3ff0000000000000",cap=10,routes=ROUTES): return name,accounts,price,cap,routes,ops
def order(user,side,px,lots,tif=2): return f"order\t{user}\t{side}\t{px}\t{lots}\t{tif}"
def buy(user,px,lots,tif=2): return order(user,0,px,lots,tif)
def sell(user,px,lots,tif=2): return order(user,1,px,lots,tif)
def mark(px): return f"mark\t{px}"
BASE=cash(_a1=1_000*USD,_a2=1_000*USD,_b0=12_000*USD,_c1=100_000*USD,_c2=100_000*USD)
QUOTES=[sell("c1",50_010,300_000),buy("c1",49_990,300_000)]
START=[at(25),create(usd=1_000*USD),at(30),move("a1",500*USD)]

def directed():
    # Free margin pays, with a long position.
    yield scenario("long",START+QUOTES+[buy("v0",50_010,50_000),at(60),move("a1",-100*USD),at(61),take_all("a1"),
        at(62),pay(10*USD),pay(0)],BASE)
    # The margin of the vault's orders pays. The two that reduce come last.
    yield scenario("orders",START+QUOTES+[buy("v0",50_010,20_000),buy("v0",49_000,200_000),buy("v0",48_000,120_000),
        sell("v0",60_000,5_000),sell("v0",55_000,5_000),buy("v0",47_000,120_000),at(60),move("a1",-300*USD),at(61),take_all("a1"),
        at(62),pay(200*USD),at(63),move("b0",-700*USD)],BASE)
    # Orders of the same value, two at one price, and a short whose bids reduce it.
    yield scenario("ties",START+QUOTES+[sell("v0",49_990,20_000),sell("v0",52_000,100_000),sell("v0",52_000,100_000),
        sell("v0",50_000,104_000),buy("v0",48_000,10_000),buy("v0",40_000,12_000),buy("v0",48_000,20_001),sell("v0",56_000,150_000),
        at(60),move("a1",-400*USD),at(61),take_all("a1"),at(62),take_all("b0")],BASE)
    # The later of two equal orders has the slot of a filled one, which comes first.
    yield scenario("reused_slot",START+QUOTES+[buy("v0",49_995,1_000),sell("v0",52_000,200_000),sell("c2",49_995,1_000),
        sell("v0",52_000,200_000),at(60),take_all("a1"),at(61),take_all("b0")],BASE)
    # The flag and a shortage together: orders leave first, then the position.
    yield scenario("both",START+[modify("b0",2,1)]+QUOTES+[buy("v0",50_010,150_000),buy("v0",49_000,150_000),buy("v0",48_500,20_000),
        at(60),move("a1",-350*USD),at(61),take_all("a1"),at(62),move("b0",-500*USD)],BASE)
    # A larger part than the free margin closes a part of the position.
    yield scenario("shortfall",START+QUOTES+[buy("v0",50_010,240_000),at(60),take_all("a1"),at(61),pay(100*USD),at(62),move("a2",50*USD),
        at(100),take_all("a1"),take_all("a2")],BASE)
    yield scenario("short",START+QUOTES+[sell("v0",49_990,240_000),mark(51_000),at(60),take_all("a1"),mark(49_500),at(61),take_all("a1"),
        at(62),pay(50*USD),at(63),take_all("a1")],BASE)
    # The flag closes the same part of the position as of the vault.
    for name,side,px in (("flag_long",0,50_010),("flag_short",1,49_990)):
        yield scenario(name,START+[modify("b0",2,1)]+QUOTES+[order("v0",side,px,100_000),at(60),move("a1",-100*USD),at(61),take_all("a1"),
            at(62),take_all("b0"),at(63),move("b0",-300*USD)],BASE,routes="06:3fd0000000000000")
    # No market, half a market, and one too thin for the whole part.
    yield scenario("one_side",START+[modify("b0",2,1),sell("c1",50_010,300_000),buy("v0",50_010,100_000),at(60),move("a1",-100*USD),
        buy("c2",20_000,300_000),at(61),move("a1",-100*USD),buy("c2",49_000,300_000),at(62),take_all("a1")],BASE)
    yield scenario("thin",START+[modify("b0",2,1)]+QUOTES+[buy("v0",50_010,100_000),sell("c2",49_990,295_000),buy("c2",49_980,2_000),
        buy("c2",47_000,50_000),at(60),move("a1",-200*USD),at(61),take_all("a1")],BASE)
    # A close of less than 10 USD is left out, and so is one of the vault's own quotes.
    yield scenario("small",START+[modify("b0",2,1)]+QUOTES+[buy("v0",50_010,1_000),at(60),move("a1",-5*USD),at(61),move("a1",-299*USD),
        at(62),move("a1",-20*USD)],BASE)
    yield scenario("own_quote",START+[modify("b0",2,1)]+QUOTES+[buy("v0",50_010,100_000),sell("v0",50_005,2_000),buy("v0",49_995,2_000),
        at(60),move("a1",-200*USD),at(61),take_all("a1")],BASE)
    # Profit and loss of the position change the commission.
    yield scenario("profit",START+QUOTES+[buy("v0",50_010,100_000),mark(52_000),at(60),move("a1",-150*USD),mark(56_789),at(61),take_all("a1")],BASE,"3ff000d1b71758e2")
    yield scenario("loss",START+QUOTES+[buy("v0",50_010,100_000),mark(45_000),at(60),move("a1",-150*USD),mark(37_000),at(61),take_all("a1"),
        at(62),move("a2",50*USD),mark(34_000),at(63),move("a2",50*USD),take_all("a1"),pay(0)],BASE)
    for cap in (1,3,50):
        yield scenario(f"cap_{cap}",START+QUOTES+[buy("v0",50_010,60_000),at(60),take_all("a1"),at(61),pay(20*USD)],BASE,cap=cap)
    # USDC in the spot account of a vault counts, in units of 10^-8 USD.
    yield scenario("spot",START+["spot\tv0\t%d"%(300*USD*100+99)]+QUOTES+[buy("v0",50_010,50_000),at(31),move("a2",100*USD),
        at(60),move("a1",-100*USD),at(61),take_all("a1"),at(62),pay(50*USD)],BASE)
    # A deposit into a vault with a position, and one maker who is a depositor.
    yield scenario("deposit",START+QUOTES+[buy("v0",50_010,100_000),mark(50_500),at(31),move("a2",400*USD),at(32),move("c1",1_000*USD),
        modify("b0",2,1),at(60),move("c1",-600*USD),at(61),take_all("a2"),at(62),pay(0)],BASE)

def random_ones(count=24):
    for seed in range(count):
        g=random.Random(0x44af2f0+seed); now=30; ops=START+QUOTES+[sell("c2",50_100,400_000),buy("c2",49_800,400_000)]
        if g.random()<.6: ops=ops+[modify("b0",2,1)]
        for _ in range(16):
            now+=g.choice([1,2,25]); ops.append(at(now)); k=g.random(); who=g.choice(["a1","a2","b0"])
            if k<.3:
                side=g.randrange(2); ops.append(order("v0",side,g.choice([50_100,49_800] if side==0 else [49_800,50_100]),g.randrange(1_000,120_000)))
            elif k<.4: ops.append(order("v0",g.randrange(2),g.choice([48_000,49_500,50_400,52_000]),g.randrange(10_000,250_000)))
            elif k<.5: ops.append(mark(g.randrange(49_000,51_000)))
            elif k<.62: ops.append(move(who,g.randrange(5*USD,200*USD)))
            elif k<.85: ops.append(move(who,-g.randrange(5*USD,200*USD)))
            elif k<.93: ops.append(take_all(who))
            else: ops.append(pay(g.randrange(10*USD,80*USD)))
        yield scenario(f"random_{seed}",ops,BASE,cap=g.choice([5,10,20]))

def all_scenarios(): return list(directed())+list(random_ones())
