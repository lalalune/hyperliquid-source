"""The scenarios: (name, users of the market, cash of each, operations). See rig.py for the words."""
import random

CASH = 100_000_000


def placed():
    """Orders that rest, trade as taker and as maker, on both sides, with and without a builder."""
    yield "rest-and-trade", "ABCK", CASH, [
        "approve A K 50", "approve B K 20",
        "order A K:50 0,50000,1000,2",
        "order B K:20 1,50000,400,1",
        "order B - 1,50000,300,1",
        "order C - 1,49900,1000,2",
    ]
    yield "sell-side", "ABCK", CASH, [
        "approve A K 100",
        "order A K:100 1,50100,777,0 1,50200,900,2",
        "order B - 0,50100,300,1",
        "order C - 0,50300,1500,2",
        "order B - 1,50300,123,2 1,50300,100,2",
        "order A K:7 0,50300,700,2",
    ]
    yield "two-builders", "ABCKL", CASH, [
        "approve A K 33", "approve A L 9", "approve B L 100",
        "order A K:33 0,49999,401,2 0,49998,333,2", "order A L:9 0,49997,500,2",
        "order B L:100 1,49990,1100,2",
        "order B L:1 1,49990,301,2",
    ]
    yield "builder-trades", "ABK", CASH, [
        "approve K K 40", "approve A K 10",
        "order K K:40 0,50000,600,2",
        "order A K:10 1,50000,250,2",
        "order A - 0,50000,300,1",
        "order K - 1,49000,900,2",
    ]
    yield "fee-zero", "ABK", CASH, [
        "approve A K 1", "order A K:0 0,50000,300,2", "order B - 1,50000,300,2", "order A K:1 1,50000,1000,2",
        "order B - 0,50000,777,2",
    ]
    yield "own-order", "ABK", CASH, [
        "approve A K 60", "order A K:60 0,50000,300,2", "order A K:60 1,50000,500,2", "order B - 0,50000,500,2",
    ]
    yield "reduce-only", "ABK", CASH, [
        "approve A K 60", "order A K:60 0,50000,500,2,r", "order B - 1,50000,900,2", "order A K:60 0,50000,600,2",
        "order B - 0,50000,900,2", "order A K:60 1,50000,900,2,r", "order A K:60 1,50000,900,2,r",
    ]
    yield "post-only", "ABK", CASH, [
        "approve A K 60", "order B - 1,50000,900,0", "order A K:60 0,50000,300,0", "order A K:60 0,49999,300,0",
        "order A K:60 0,49999,300,1", "order B - 1,49999,300,1",
    ]


def authorised():
    """What the approval allows, whose it is, and the order of the errors."""
    yield "approval", "ABK", CASH, [
        "order A K:0 0,50000,300,2",
        "approve A K 0", "order A K:0 0,50000,300,2",
        "approve A K 150", "order A K:100 0,50000,300,2", "order A K:101 0,50000,300,2",
        "order B K:101 0,50000,300,2", "order B K:100 0,50000,300,2",
        "approve A K 10", "order A K:11 0,50000,300,2", "order A K:10 0,50000,300,2",
        "order A L:1 0,50000,300,2", "order A L:0 0,50000,300,2",
        "approve A K 0", "order A K:1 0,50000,300,2", "order A K:0 0,50000,300,2",
        "order B - 1,50000,900,2",
    ]
    yield "error-order", "ABK", CASH, [
        "order A K:1 0,50000,10,2",
        "order A K:1 0,70000,300,2", "order A K:101 0,70000,300,2",
        "order A K:101 0,50000,10,2",
        "order A K:1 0,50000,300,2 0,70000,300,2",
        "approve A K 1",
        "order A K:1 0,50000,10,2", "order A K:1 0,70000,300,2",
        "order A K:1 0,50000,10,2 0,50000,300,2 1,50000,300,0",
        "order A K:2 0,50000,10,2 0,50000,300,2",
        "order A K:1 1,50000,300,0,r",
    ]
    yield "shares", "ABCKL", CASH, [
        "approve A K 100",
        "order A K:100:A=1,B=1,C=1,L=1,A=1,B=1 0,50000,300,2",
        "order A K:101:A=1,B=1,C=1,L=1,A=1,B=1 0,50000,300,2",
        "order A K:100:B=0 0,50000,300,2",
        "order A K:100:K=1 0,50000,300,2",
        "order A K:100:B=50000,C=50001 0,50000,300,2",
        "order A K:100:B=1,B=1 0,50000,300,2",
        "order A K:100:O=1 0,50000,300,2",
        "order B K:100:O=1 0,50000,300,2", "order B K:100:C=1 0,50000,300,2",
        "spot O", "order A K:100:O=1 0,50000,300,2",
        "order A K:100:B=30000,C=20000 0,50000,300,2",
        "order A K:77:L=100000 0,50000,300,2",
        "order B - 1,50000,250,2", "order B - 1,50000,350,2", "order B - 1,50000,300,2",
        "order A K:99:A=33333,B=33333,C=33333 1,50000,501,2",
        "order B - 0,50000,501,2",
    ]
    yield "sub-account", "ABEK", CASH, [
        "sub E A",
        "approve E K 50", "order E K:10 0,50000,300,2",
        "approve A K 20", "order E K:50 0,50000,300,2", "order E K:20 0,50000,300,2",
        "order B - 1,50000,300,2",
        "order E K:20 1,50000,400,2", "order B - 0,50000,250,2",
    ]


def short():
    """The fee takes part in the margin test and may take the last of a balance."""
    for fee in (0, 10, 100):
        builder = "K:%d" % fee
        yield "taker-short-%d" % fee, "ABK", CASH, [
            "approve A K 100", "cash A 2000000", "order B - 1,50000,2000,2",
            "order A %s 0,50000,990,2" % builder, "order A %s 0,50000,990,2" % builder,
        ]
        yield "maker-short-%d" % fee, "ABK", CASH, [
            "approve A K 100", "order A %s 1,50000,980,2" % builder,
            "cash A 1970000", "order B - 0,50000,2000,2", "order A %s 1,50000,300,2" % builder,
        ]
    # A long position of 950 lots cost 47,500,000. The fee of a close is 47,500 and the base fee 21,375.
    for equity in (0, 25_000, 68_874, 68_875, 90_000):
        yield "close-with-%d" % equity, "ABK", CASH, [
            "approve A K 100", "order A - 0,50000,950,2", "order B - 1,50000,2000,2",
            "order B - 0,50000,3000,2", "cash A %d" % (equity - 47_500_000), "order A K:100 1,50000,950,2,r",
            "order A K:100 1,50000,950,2",
        ]
        yield "maker-close-with-%d" % equity, "ABK", CASH, [
            "approve A K 100", "order A - 0,50000,950,2", "order B - 1,50000,950,2",
            "order A K:100 1,50000,950,2,r", "cash A %d" % (equity - 47_500_000), "order B - 0,50000,950,2",
        ]


def changed():
    """A change keeps the builder of the old order, a cancel gives nothing back."""
    yield "modify", "ABK", CASH, [
        "approve A K 45",
        "order A K:45 0,49900,1000,2", "modify A 100 0 0,49800,500,2",
        "approve A K 0", "modify A 101 0 0,49900,700,2",
        "order B - 1,49900,300,2",
        "modify A 102 1 0,49950,800,2", "order B - 1,49950,100,1",
        "modify A 102 1 0,49950,800,2", "modify A 102 0 0,49950,800,2",
        "order B - 1,50100,900,2",
        "modify A 104 0 0,50100,950,2",
    ]
    yield "modify-refused", "ABK", CASH, [
        "approve A K 45", "order A K:45 0,49900,1000,2", "order B - 1,50000,500,2",
        "modify A 100 0 0,50000,300,0", "order A K:45 0,49900,1000,2", "modify A 103 0 0,49900,10,2",
        "order A K:45 1,50100,400,2", "modify A 106 0 1,50000,400,2", "order B - 0,50000,400,2",
    ]
    yield "cancel", "ABK", CASH, [
        "approve A K 45", "order A K:45 0,49900,1000,2 0,49800,500,2", "order B - 1,49900,300,2",
        "cancel B 100", "cancel A 100", "cancel A 100", "order B - 1,49800,500,2",
    ]


def rebates():
    """The referral terms, a rebate of the maker and the stake of the builder."""
    yield "referred", "ABCDKL", CASH, [
        "terms 0.04 0.1 0=0", "approve A K 50", "approve B K 0", "refer A C", "refer B D",
        "order A K:50 0,50000,2000,2", "order B - 1,50000,1000,2", "order B - 1,50000,500,1",
        "order B - 1,50000,900,2", "order A K:21 0,50000,1000,2",
    ]
    yield "maker-rebate", "ABK", CASH, [
        "approve A K 50", "approve B K 50", "fees A 0.0003 -0.00002 0 1", "fees B 0.0002 -0.00001 0 1",
        "order A K:50 0,50000,2000,2", "order B K:30 1,50000,1200,2", "order B K:3 1,50000,1200,2",
    ]
    # Only the local chain (0) rewards the stake of a builder and of a referrer (0x3c15a23).
    stake = [
        "terms 0.04 0.1 0=0,1=0.05,10=0.2,100=0.4", "approve A K 50", "approve B L 50", "approve K L 1", "approve L K 1",
        "fees K 0.00045 0.00015 100 1", "fees L 0.00045 0.00015 1 1", "fees A 0.00045 0.00015 0 0.5",
        "refer A C", "refer B C",
        "order A K:50 0,50000,2000,2", "order B L:50 1,50000,1234,2", "order B - 1,50000,300,1",
        "order A L:0 0,50000,400,2", "approve A L 5", "order A L:5 1,50000,700,1", "order B - 0,50000,1300,2",
        "order A K:0 1,50000,1300,2",
    ]
    yield "builder-stake", "ABCKL", CASH, stake
    yield "builder-stake-local", "ABCKL", CASH, stake, 0
    stake = [
        "terms 0.04 0.1 0=0,1=0.05,10=0.2,100=0.4", "approve A K 50", "approve K K 0",
        "fees K 0.00045 0.00015 10 1", "fees A 0.00036 0.00012 100 1", "refer A C",
        "order A K:50:L=25000,B=1 0,50000,2000,2", "order B - 1,50000,1234,2",
        "fees A 0.00036 0.00012 1 0.7", "order B - 1,50000,766,2", "order A K:12:L=99999 1,50000,2000,2",
        "order B - 0,50000,1999,2",
    ]
    yield "own-stake", "ABCKL", CASH, stake
    yield "own-stake-local", "ABCKL", CASH, stake, 0


def isolated():
    """The fee of an isolated position: opened, extended, reduced, closed and turned, as taker and as maker."""
    for name, mode in [("isolated-taker", "A"), ("isolated-maker", "B"), ("isolated-both", "AB")]:
        yield name, "ABK", CASH, ["leverage %s 0 5" % user for user in mode] + [
            "approve A K 100", "approve B K 70",
            "order B K:70 1,50000,1000,2", "order A K:100 0,50000,600,2", "order A K:33 0,50000,400,2",
            "order B K:70 0,49900,2500,2", "order A K:100 1,49900,300,2,r", "order A K:100 1,49900,700,2",
            "order A K:9 1,49900,900,2", "order B - 1,49900,900,2", "order A K:100 0,49900,900,2",
        ]
    # 1,000 lots at 50,000 need 10,000,000 at leverage 5. Both fees come out of the position.
    for cash in (10_072_500, 10_000_000, 9_999_999):
        yield "isolated-open-with-%d" % cash, "ABK", CASH, [
            "approve A K 100", "leverage A 0 5", "cash A %d" % cash,
            "order B - 1,50000,1000,2", "order A K:100 0,50000,1000,2",
        ]
        yield "isolated-maker-with-%d" % cash, "ABK", CASH, [
            "approve A K 100", "leverage A 0 5", "order A K:100 0,50000,1000,2", "cash A %d" % cash,
            "order B - 1,50000,1000,2",
        ]


def mixed(seed, rounds, name="mixed", cash=CASH):
    """Random actions of four users with three builders, some with isolated margin."""
    rng = random.Random(seed)
    users, builders = "ABCD", "KLA"
    ops, approved, orders = [], {}, 100
    for user in users:
        for builder in rng.sample(builders, 2):
            approved[user, builder] = rng.choice([1, 7, 10, 33, 100])
            ops.append("approve %s %s %d" % (user, builder, approved[user, builder]))
    margin = lambda user: "leverage %s %d %d" % (user, rng.randrange(2), rng.randrange(1, 26))  # noqa: E731
    if name != "mixed":
        ops += [margin(user) for user in users] + ["cash %s %d" % (user, cash) for user in users]
    for _ in range(rounds):
        user = rng.choice(users)
        side = rng.randrange(2)
        row = lambda: "%d,%d,%d,%d%s" % (  # noqa: E731
            side, 50_000 + rng.randrange(-60, 61) + 30 * (1 - 2 * side) * -1, rng.randrange(210, 900),
            rng.choice([0, 1, 2, 2, 2, 2]), ",r" if rng.random() < 0.08 else "")
        if name != "mixed" and rng.random() < 0.1:
            ops.append(margin(user))
        pick = rng.random()
        if pick < 0.75:
            builder = "-"
            if rng.random() < 0.7:
                who = rng.choice(builders)
                builder = "%s:%d" % (who, rng.randrange(approved.get((user, who), 0) + 2))
                if rng.random() < 0.3:
                    others = rng.sample([u for u in "ABCDKL" if u != who], rng.randrange(1, 4))
                    builder += ":" + ",".join("%s=%d" % (u, rng.randrange(1, 33_334)) for u in others)
            ops.append("order %s %s %s" % (user, builder, " ".join(row() for _ in range(rng.choice([1, 1, 2])))))
        elif pick < 0.9:
            ops.append("modify %s @ %d %s" % (user, rng.randrange(2), row()))
        else:
            ops.append("cancel %s @" % user)
    return "%s-%d" % (name, seed), "ABCDKL", CASH, ops


def scenarios():
    for group in (placed, authorised, short, changed, rebates, isolated):
        yield from group()
    for seed in range(10):
        yield mixed(seed, 40)
    for seed in range(10, 18):
        yield mixed(seed, 40, "margin", 12_000_000)
