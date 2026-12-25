"""Sequences of vault actions. An address is one repeated byte, or `vN` for vault N."""
import random
FEE=10_000_000_000
USD=1_000_000
ROUTES="06:3fd0000000000000 07:3fb0000000000000"

def cash(**who): return " ".join("%s:%d"%(k[1:],v) for k,v in sorted(who.items()))
def scenario(name,ops,accounts,price="3ff0000000000000",mode=0,routes=ROUTES): return name,accounts,price,mode,routes,ops

BASE=cash(_a1=1_000*USD,_a2=1_000*USD,_b0=11_000*USD)
def create(user="b0",usd=100*USD,fee=FEE,nonce=7,name="My vault",text="description of it"):
    return f"create\t{user}\t{usd}\t{fee}\t{nonce}\t{name}\t{text}"
def move(user,usd,vault="v0"): return f"transfer\t{user}\t{vault}\t{int(usd>0)}\t{abs(usd)}"
def take_all(user,vault="v0"): return f"transfer\t{user}\t{vault}\t0\t0"
def pay(usd,user="b0",vault="v0"): return f"distribute\t{user}\t{vault}\t{usd}"
def modify(user,deposits,closes,vault="v0"): return f"modify\t{user}\t{vault}\t{deposits}\t{closes}"
def gain(usd,vault="v0"): return f"gain\t{vault}\t{usd}"
def at(sec,ns=0,day=1): return f"clock\t{day}\t{sec}\t{ns}"

def directed():
    yield scenario("lifecycle",[at(25),create(usd=400*USD),at(30),move("a1",300*USD),at(31),move("a2",200*USD),at(32),move("a1",-100*USD),
        at(60),move("a1",-100*USD),at(61),pay(50*USD),at(62),take_all("a2"),at(63),take_all("a1"),
        at(64),pay(0),at(65),move("a1",5*USD),pay(0)],BASE)
    yield scenario("profit",[at(25),create(usd=400*USD),at(30),move("a1",300*USD),gain(400*USD),at(60),move("a1",-300*USD),
        at(61),pay(100*USD),gain(33_333_333),at(62),move("a1",-77_777_777),at(63),pay(0),pay(0)],BASE,"3ff8000000000000")
    yield scenario("loss",[at(25),create(usd=400*USD),at(30),move("a1",300*USD),gain(-200*USD),at(60),move("a1",-75*USD),
        at(61),pay(10*USD),gain(-1),at(62),take_all("a1"),at(63),take_all("a1"),at(64),pay(0)],BASE)
    # No equity, then a negative balance, then a small one again.
    yield scenario("insolvent",[at(25),create(),at(30),move("a1",300*USD),gain(-400*USD),at(60),take_all("a1"),at(61),move("a1",-5*USD),
        at(62),move("a2",50*USD),pay(10*USD),pay(0),gain(-50*USD),at(63),take_all("a1"),at(64),move("a2",50*USD),pay(10*USD),pay(0),
        gain(50*USD+1),at(65),move("a2",50*USD),at(66),take_all("a1"),gain(3),at(67),take_all("a1"),pay(0)],BASE)
    yield scenario("closed",[at(25),create(usd=400*USD),at(30),move("a1",300*USD),gain(-400*USD),at(60),take_all("a1"),at(61),pay(0),
        at(62),move("a2",50*USD),gain(-1),at(63),take_all("a1"),at(64),pay(0),pay(10*USD),at(65),move("a2",50*USD),
        gain(20*USD),at(66),move("a2",50*USD),at(67),take_all("a1")],BASE)
    yield scenario("rejections",[at(25),create(usd=99_999_999),create(fee="-"),create(fee=FEE-1),create(usd=1_001*USD),
        create(name="ab"),create(name="n"*51),create(name="n"*101),create(text="short"),create(text="d"*251),create(),
        create(user="a1"),at(25,1),move("a1",5*USD),at(25,300_000_000),move("a1",5*USD),at(25,300_000_001),move("a1",5*USD),
        at(26),move("a1",5*USD-1),at(27),move("a1",1_001*USD),at(28),move("a1",10*USD,"ee"),at(29),move("a1",0xccccccccccccccc),
        at(30),move("a1",-5*USD),at(31),move("a2",50*USD),pay(10*USD,"a1"),pay(9_999_999),pay(50*USD+1),pay(150*USD+1),
        pay(0xccccccccccccccc),pay(0,vault="ee"),modify("a1",0,2),modify("b0",0,2,"ee"),
        at(50),move("a2",-1),at(51),move("a2",-1),at(52),move("a2",-46*USD),at(53),move("a2",-51*USD),at(54),move("a2",-45*USD)],BASE)
    # The leader keeps 5% of the vault and 100 USD.
    yield scenario("leader_share",[at(25),create(),at(30),move("a1",1_900*USD),at(31),move("a1",1),at(32),move("a1",5*USD),
        at(33),move("b0",100*USD),at(34),move("a1",5*USD),at(60),move("b0",-95*USD),at(61),move("b0",-94*USD),at(62),take_all("b0"),
        at(63),move("a1",-1_000*USD),at(64),take_all("b0"),at(65),move("a1",-900*USD),at(66),move("b0",-50*USD)],
        cash(_a1=2_000*USD,_b0=11_000*USD))
    yield scenario("flags",[at(25),create(),modify("b0",0,2),at(30),move("a1",50*USD),modify("b0",1,1),at(31),move("a1",50*USD),
        modify("b0",2,2),at(60),move("a1",-20*USD),modify("b0",2,0),at(61),move("a1",-20*USD),modify("a1",1,1)],BASE)
    yield scenario("two_vaults",[at(25),create(),create(user="a1",name="my VAULT"),create(user="a1",name="Other",nonce=8),
        at(30),move("a2",100*USD),at(31),move("a2",60*USD,"v1"),gain(-10*USD),gain(77_777_777,"v1"),
        at(60),take_all("a2","v1"),at(61),take_all("a2"),pay(0,"a1","v1"),at(62),move("v0",10*USD,"v1"),pay(0)],
        cash(_a1=10_500*USD,_a2=400*USD,_b0=11_000*USD))
    for mode in (1,2,3):
        yield scenario(f"chain_{mode}",[at(25,5),create(),at(30,999_999_999),move("a1",33_333_333),at(50,999_999_998),take_all("a1"),
            at(51,299_999_999),take_all("a1"),at(30,999_999_998,5),take_all("a1"),at(31,299_999_999,5),take_all("a1"),pay(0)],BASE,mode=mode)
    # The commission of a leader without a part in the vault, and a recipient that is a depositor.
    yield scenario("fee_to_depositor",[at(25),create(),at(30),move("06",1_000*USD),gain(500*USD),at(60),take_all("06"),at(61),pay(0)],
        BASE,"400599999999999a")
    # More depositors than a ring holds.
    many=["%02x"%n for n in range(0x20,0x62)]
    ops=[at(25),create()]
    for i,who in enumerate(many): ops+=[at(26+i),move(who,(5+i%7)*USD+i)]
    ops+=[gain(31*USD),at(200),move(many[3],-3*USD),at(201),take_all(many[40]),pay(12*USD),at(202),move(many[40],9*USD),pay(0)]
    yield scenario("many",ops,cash(_b0=11_000*USD,**{"_"+w:50*USD for w in many}))

def random_ones(count=40):
    for seed in range(count):
        g=random.Random(0x44ae810+seed)
        users=["a1","a2","a3","b0"]
        amount=lambda: g.choice([g.randrange(5,400)*USD,g.randrange(1,400*USD),g.randrange(5*USD,60*USD)])
        ops=[at(1),create(usd=g.randrange(100*USD,900*USD))]; now=1; seen=False
        for _ in range(18):
            now+=g.choice([1,1,3,21])
            ops.append(at(now,g.randrange(10**9)))
            kind=g.random(); who=g.choice(users)
            if kind<.4: ops.append(move(who,amount()))
            elif kind<.6: ops.append(move(who,-amount()))
            elif kind<.72: ops.append(take_all(who))
            elif kind<.88: ops.append(gain(g.choice([1,1,-1])*amount()))
            elif kind<.98: ops.append(pay(amount()))
            else: ops.append(modify("b0",g.randrange(3),g.randrange(3)))
        now+=21; ops+=[at(now),take_all("a1"),at(now+1),pay(0)]
        price=g.choice(["3ff0000000000000","3ff000d1b71758e2","3feff972474538ef"])
        yield scenario(f"random_{seed}",ops,cash(_a1=1_000*USD,_a2=700*USD,_a3=333_333_333,_b0=12_000*USD),price)

def all_scenarios(): return list(directed())+list(random_ones())
