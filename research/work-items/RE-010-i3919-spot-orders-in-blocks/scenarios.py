"""The scenarios: (name, users, USDC of each in units of 10^-8, operations). See rig.py for the words.

Pair 0 (asset 10000) is PURR/USDC: a price of 5000000 is 0.05 USDC and 50,000 in the book, a lot is
10^6 in a request and 10^6 units of the token. Pair 1 (asset 10001) is JEFF/USDC, whose deployer K gets
40% of the fees in JEFF: a price of 2 USDC is 200,000,000 in both, a lot is one token of 10^5 units."""
import random

USDC = 10**12
LOT, ONE = 10**6, 10**8


def purr(side, px, lots, tif, more=""):
    return "10000:%d,%d,%d,%d%s" % (side, px * 100, lots * LOT, tif, more)


def jeff(side, px, lots, tif, more=""):
    return "10001:%d,%d,%d,%d%s" % (side, px, lots * ONE, tif, more)


def order(user, *rows):
    return "order %s %s" % (user, " ".join(rows))


def placed():
    """Orders that rest, trade as taker and as maker, on both sides, and are cancelled."""
    yield "rest-and-cancel", "AB", USDC, [
        order("A", purr(0, 50000, 40000, 2), purr(1, 50100, 30001, 0, ",c7")), order("B", jeff(1, 200000000, 77, 2)),
        order("A", jeff(0, 199990000, 5, 2)), "cancel A 0 100", "cancel A 0 101", "cancel A 0 101", "cancel A 1 102",
        "cancel B 1 102", "cancel A 1 @",
    ]
    yield "rest-and-trade", "ABC", USDC, [
        order("A", purr(0, 50000, 40000, 2)), order("B", purr(1, 50000, 20000, 2)), order("B", purr(1, 49000, 20001, 1)),
        order("C", purr(1, 49900, 50000, 2)), order("A", purr(0, 50200, 60000, 2)), "cancel A 0 @",
        order("C", purr(0, 49000, 30000, 2)), "seed",
    ]
    yield "deployer-share", "ABK", USDC, [
        order("A", jeff(0, 200000000, 777, 2)), order("B", jeff(1, 199900000, 123, 2)), order("B", jeff(1, 200000000, 701, 2)),
        order("A", jeff(0, 200010000, 7, 1)), order("K", jeff(0, 200010000, 13, 1)), order("K", jeff(1, 200020000, 9, 2)),
        order("A", jeff(0, 200020000, 5, 2)),
    ]
    yield "sweep", "ABC", USDC, [
        order("A", purr(1, 50100, 21000, 2), purr(1, 50200, 22000, 2)), order("B", purr(1, 50100, 23000, 2)),
        order("C", purr(0, 50200, 60001, 2)), order("C", purr(0, 50300, 90000, 1)), order("C", purr(1, 50200, 25000, 1)),
    ]
    yield "post-only", "AB", USDC, [
        order("B", purr(1, 50100, 20000, 0)), order("A", purr(0, 50100, 20000, 0)), order("A", purr(0, 50000, 20000, 0)),
        order("B", purr(1, 50000, 20000, 0), purr(1, 50000, 20000, 1)),
    ]
    yield "own-order", "AB", USDC, [
        order("A", purr(0, 50000, 20000, 2)), order("A", purr(1, 50000, 30000, 2)), order("B", purr(0, 50000, 20000, 2)),
        order("A", purr(0, 50000, 40000, 2)), order("A", jeff(1, 200000000, 50, 2)), order("A", jeff(0, 200000000, 50, 1)),
    ]
    yield "client-ids", "AB", USDC, [
        order("A", purr(0, 50000, 20000, 2, ",c5"), purr(0, 49900, 20100, 2, ",c6")),
        order("B", purr(1, 49900, 30000, 2, ",c5")), order("A", purr(0, 50000, 20000, 2, ",c6")), "cancel A 0 @",
    ]


def refused():
    """The order of the checks. Each row has more than one fault."""
    ok = purr(0, 50000, 20000, 2)
    yield "assets", "AB", USDC, [
        order("A", "10002:0,5000000,20000000000,2"), order("A", ok, "10002:0,5000000,20000000000,2"),
        order("A", ok, "9:0,5000000,20000000000,2"), order("A", ok, "0:0,50000,20000000000,2"),
        order("A", ok, "110000:0,5000000,20000000000,2"), order("A", ok, jeff(0, 200000000, 5, 2)),
    ]
    yield "row-checks", "AB", USDC, [
        order("A", "10000:0,5000001,20000000001,2"), order("A", "10000:0,5000100,20000000001,2"),
        order("A", "10000:0,0,20000000000,2"), order("A", "10000:0,5000100,0,2,r"), order("A", purr(0, 50001, 20000, 2, ",r")),
        order("A", purr(0, 500010, 20000, 2)), order("A", purr(0, 40000, 20000, 2)), order("A", purr(0, 10000, 20000, 2)),
        order("A", purr(0, 70000, 20000, 2)), order("A", purr(0, 50000, 19999, 2)), order("A", purr(0, 50000, 20000, 2, ",c0")),
        order("A", purr(0, 50000, 9 * 10**12, 2)), order("A", purr(0, 50000, 10**9, 1)), order("A", purr(0, 50000, 10**13 // 9, 2)),
        order("A", purr(1, 50000, 10**12 + 1, 2)), order("A", purr(0, 50000, 20000, 3)), order("A", purr(0, 50000, 20000, 4)),
        order("A", jeff(0, 200000001, 5, 2)), order("A", jeff(0, 200000000, 4, 2)), order("A", "10001:0,200000000,500000001,2"),
        order("A", ok, purr(0, 50000, 0, 2)), order("A", ok, purr(0, 50000, 1, 2), ok),
    ]
    yield "halted-quote", "AB", USDC, [
        ok_ := order("A", ok), "halt 1", ok_, order("A", purr(0, 50000, 20000, 2, ",r")), order("A", purr(0, 50000, 0, 2)),
        order("A", "10000:0,5000100,20000000001,2"), "cancel A 0 100", "halt 0", ok_,
    ]
    yield "spot-off", "AB", USDC, ["off 1", order("A", ok), order("A", "10002:0,5000000,20000000000,2"), "off 0", order("A", ok)]
    yield "closed-pair", "AB", USDC, [
        "open 1", order("A", ok, jeff(0, 200000000, 5, 2)), order("A", purr(0, 50000, 1, 2)), order("A", purr(0, 50000, 20001, 9 % 4)),
        "open 0 1", order("A", ok),
    ]
    yield "frozen", "ABC", USDC, [
        order("B", purr(1, 50000, 40000, 2)), "freeze A 1", order("A", ok), order("A", purr(0, 50001, 0, 2)),
        order("A", jeff(0, 200000000, 5, 2)), order("A", jeff(0, 200000000, 5, 2), ok), "freeze B 1", order("C", ok),
        "off 1", order("B", ok), "sub C B", order("C", ok),
    ]
    yield "restricted", "ABC", USDC, [
        order("B", purr(1, 50000, 40000, 2)), "restrict A", "freeze A 1", order("A", ok), order("A", purr(0, 50000, 20000, 2, ",r")),
        "sub C A", order("C", ok), order("C", "10002:0,5000000,20000000000,2"), "restrict B", order("A", jeff(0, 200000000, 5, 2)),
    ]
    yield "post-only-period", "AB", USDC, [
        "height 100", order("A", ok), order("A", purr(0, 50000, 20000, 0)), order("A", purr(0, 50001, 20000, 2)),
        order("A", purr(0, 10000, 20000, 2)), order("A", purr(0, 50000, 1, 2)), order("B", purr(1, 50000, 20000, 1)),
        order("A", purr(0, 50000, 20000, 0), ok), "height 5001", order("B", purr(1, 50000, 20000, 1)),
    ]


def short():
    """What the balances allow."""
    yield "short-quote", "ABC", 10**9, [
        order("A", purr(0, 50000, 20000, 2)), order("A", purr(0, 50000, 20000, 2)), "cancel A 0 100", "fund A 0 999999999",
        order("A", purr(0, 50000, 20000, 2)), order("A", purr(0, 49990, 20100, 0)), "fund A 0 3000000000",
        order("A", purr(0, 49000, 21000, 2)), order("B", purr(1, 50000, 60000, 2)), order("A", purr(0, 50000, 50000, 2)),
        order("A", purr(0, 50000, 39420, 1)), order("A", purr(0, 50000, 39000, 1)),
    ]
    yield "short-base", "ABC", USDC, [
        "fund A 1 20000000000", order("A", purr(1, 50000, 20000, 2)), order("A", purr(1, 50100, 20000, 2)),
        order("B", purr(0, 50000, 12345, 2)), order("A", purr(1, 50000, 30000, 1)), order("B", purr(0, 50000, 20000, 2)),
        order("A", purr(1, 50000, 30000, 2)),
    ]
    yield "maker-without-balance", "ABC", USDC, [
        order("A", purr(0, 50000, 40000, 2)), "fund A 0 1000000000", order("C", purr(0, 49900, 40000, 2)),
        order("B", purr(1, 49900, 50000, 2)), order("A", purr(1, 50000, 40000, 2)), "fund A 1 3", order("B", purr(0, 50000, 30000, 2)),
    ]
    yield "whole-balance", "AB", 10**9, [
        order("A", purr(0, 50000, 20000, 2)), order("B", purr(1, 50000, 20000, 1)), order("A", purr(1, 50000, 20000, 2)),
    ]


def fees():
    """Rates of users, rebates, referrers and stake."""
    trade = [order("A", purr(0, 50000, 60000, 2)), order("B", purr(1, 50000, 23456, 1)), order("B", purr(1, 49900, 40001, 2)),
             order("A", purr(0, 49900, 33333, 1))]
    yield "user-rates", "ABK", USDC, ["rates A 0.0005 0.0001 0 1", "rates B 0.00091 0.00033 0 1", *trade]
    yield "maker-rebate", "ABK", USDC, [
        "rates A 0.0005 -0.0002 0 1", "rates B 0.0007 -0.0003 0 1", *trade, order("B", jeff(1, 200000000, 100, 2)),
        order("A", jeff(0, 200000000, 73, 1)), order("A", jeff(0, 200000000, 100, 2)), order("B", jeff(1, 200000000, 60, 1)),
    ]
    yield "referred", "ABCK", USDC, [
        "terms 0.04 0.1 0=0", "rates A 0.0007 0.0004 0 1", "rates B 0.0007 0.0004 0 1", "refer A C", "refer B C", *trade,
        order("A", jeff(0, 200000000, 73, 2)), order("B", jeff(1, 200000000, 73, 2)),
    ]
    yield "staked", "ABCK", USDC, [
        "terms 0.04 0.1 1=0.05,10=0.1", "rates A 0.0007 0.0004 10 1", "rates B 0.0007 0.0004 1 0.5", "refer B C", *trade,
    ]
    yield "staked-local", "ABCK", USDC, [
        "terms 0.04 0.1 1=0.05,10=0.1", "rates A 0.0007 0.0004 10 1", "rates B 0.0007 0.0004 1 0.5", "refer B C", *trade,
    ], 0
    yield "sub-account", "ABCK", USDC, [
        "sub A C", "terms 0.04 0.1 0=0", "rates A 0.0007 0.0004 0 1", "rates C 0.0003 0.0001 0 1", "refer C K", *trade,
    ]


def random_orders(count=24, seed=0x3919):
    """Many orders of four users with small balances on both pairs."""
    rng = random.Random(seed)
    for n in range(count):
        ops = []
        for user in "ABCD":
            if rng.random() < 0.4:
                ops.append("fund %s 1 %d" % (user, rng.randrange(10**10, 9 * 10**10)))
            if rng.random() < 0.4:
                ops.append("fund %s 2 %d" % (user, rng.randrange(10**6, 5 * 10**7)))
        if n % 3 == 0:
            ops += ["rates %s %g %g 0 1" % (user, rng.choice((0.0007, 0.0002)), rng.choice((0.0004, -0.0001, 0.0)))
                    for user in "ABC"]
        for _ in range(rng.randrange(14, 26)):
            user = rng.choice("ABCD")
            if rng.random() < 0.15:
                ops.append("cancel %s %d @" % (user, rng.randrange(2)))
                continue
            rows = []
            for _ in range(rng.choice((1, 1, 1, 2, 3))):
                side, tif = rng.randrange(2), rng.choice((2, 2, 2, 2, 1, 0))
                if rng.random() < 0.65:
                    rows.append(purr(side, rng.randrange(49700, 50300, 100), rng.randrange(19000, 60000), tif))
                else:
                    rows.append(jeff(side, rng.randrange(199600000, 200400000, 100000), rng.randrange(4, 200), tif))
            ops.append(order(user, *rows))
        yield "random-%d" % n, "ABCDK", rng.choice((10**10, 4 * 10**9, USDC)), ops


def scenarios():
    for group in (placed, refused, short, fees, random_orders):
        yield from group()
