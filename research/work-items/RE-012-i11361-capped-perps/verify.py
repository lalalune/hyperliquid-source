#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the /info reply `perpsAtOpenInterestCap` of node #115 for Main and for created DEXes.

Reads the pinned ELF as data; nothing of it is executed. Interprets, on registry rows laid out as in
RE-012-i11361-deployed-dex-replies, what the reader at 0x2a4eb83 does: the lookup of the name 0x446af70, the
set of names 0x2eed380 (walk 0x2eec960, test 0x44883f0 with its sum 0x37c1480) and the writer 0x2ef4640.
Served: the allocator, memcpy, memset, memcmp and bcmp. Writes vectors.json with --write; otherwise
compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("dexes", HERE.parent / "RE-012-i11361-deployed-dex-replies/verify.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
R, X, D, require = B.R, B.X, B.D, B.require

LOOKUP, SET, WALK, TEST, SUM, WRITER = 0x446AF70, 0x2EED380, 0x2EEC960, 0x44883F0, 0x37C1480, 0x2EF4640
FOUND = 0x1A2
PRICE_ROW = 0x60
NONE = 2**64 - 1


def main_dex(assets, at_cap):
    return dict(name="", assets=assets, at_cap=at_cap)


def dex(assets, prices, sizes, caps, total, name="xyz", shape="ring"):
    return dict(name=name, assets=assets, prices=prices, sizes=sizes, caps=caps, total=total, shape=shape)


class World(B.World):
    def __init__(self, image, rows, patches=None):
        super().__init__(image, [None if "at_cap" in row else dict(
            name=row["name"], full="", updater=None, assets=row["assets"], caps=row["caps"], subs=[],
            limits=(row["total"], 0, 0), shape=row["shape"], fee=None, deployer=B.OWNER) for row in rows], patches)
        self.m.real |= {LOOKUP, WALK, TEST, SUM}
        mem = self.mem
        for i, row in enumerate(rows):
            at = self.rows + B.ROW * i
            if "at_cap" in row:
                names = self.block(0x20 * len(row["assets"]))
                for k, name in enumerate(row["assets"]):
                    self.b.string(names + 0x20 * k, name.encode())
                mem.put_bytes(at, struct.pack("<3Q", len(row["assets"]), names, len(row["assets"])))
                if row["at_cap"]:
                    leaf = self.block(0x68)
                    mem.put_bytes(leaf + 8, struct.pack("<%dQ" % len(row["at_cap"]), *sorted(row["at_cap"])))
                    mem.write(leaf + 0x62, 2, len(row["at_cap"]))
                    mem.put_bytes(at + 0x3D0, struct.pack("<3Q", leaf, 0, len(row["at_cap"])))
                continue
            # The other lanes of a price row hold a price that would put every asset at its cap.
            prices = self.block(PRICE_ROW * len(row["prices"]))
            for k, price in enumerate(row["prices"]):
                mem.put_bytes(prices + PRICE_ROW * k, struct.pack("<Q", NONE) * 12)
                mem.write(prices + PRICE_ROW * k + 0x20, 8, price)
            mem.put_bytes(at + 0x148, struct.pack("<3Q", len(row["prices"]), prices, len(row["prices"])))
            self.u64_map(at + 0xF0, row["shape"], row["sizes"])
        self.state_blocks = set(self.heap.live)

    def ask(self, name):
        mem = self.mem
        text, found, state, names, out = (self.place(size) for size in (0x40, 0x90, 0x28, 0x18, 0x90))
        mem.put_bytes(text, name.encode())
        self.m.run(LOOKUP, {X.RDI: found, X.RSI: self.state + 0x1330, X.RDX: text, X.RCX: len(name)})
        if mem.read(found, 2) != FOUND:
            return "error %#x" % mem.read(found, 2)
        row = mem.read(found + 8, 8)
        mem.put_bytes(state, struct.pack("<5Q", row, 0, mem.read(row + 0x10, 8), row, row))
        self.m.run(SET, {X.RDI: names, X.RSI: state})
        self.m.run(WRITER, {X.RDI: out, X.RSI: names})
        require(mem.read(out + R.STATUS, 2) == 200, "status")
        return mem.bytes_at(mem.read(out + R.BODY_PTR, 8), mem.read(out + R.BODY_LEN, 8)).decode()


BIG = 10**15
ONE, TWO, THREE = ["xyz:AA"], ["xyz:BB", "xyz:AA"], ["xyz:ZZ", "xyz:B", "xyz:AA"]
MAIN = main_dex(["BTC", "ETH"], [])
# The row that is asked is the last; the others stand before it, so its index is its place.
CASES = {
    "Main, no asset": [MAIN],
    "Main, one asset": [main_dex(["BTC", "ETH"], [1])],
    "Main, the names are sorted": [main_dex(["ZEC", "ETH", "BTC"], [0, 2])],
    "Main, an asset that is not in the universe": [main_dex(["BTC"], [0, 1, 10_000])],
    "Main, one name twice": [main_dex(["BTC", "BTC"], [0, 1])],
    "Main, a name with a quote": [main_dex(['a"b\\'], [0])],
    "a new DEX without trades": [MAIN, dex(TWO, [10, 20], [], [(10_000, 5), (10_001, 5)], BIG)],
    "no cap and no trades": [MAIN, dex(TWO, [10, 20], [], [], 0)],
    "caps of 0 without trades": [MAIN, dex(TWO, [10, 20], [], [(10_000, 0), (10_001, 0)], 0)],
    "at nine tenths": [MAIN, dex(ONE, [3], [(10_000, 300)], [(10_000, 1000)], BIG)],
    "above nine tenths by one": [MAIN, dex(ONE, [53], [(10_000, 17)], [(10_000, 1000)], BIG)],
    "nine tenths of 11 is 9": [MAIN, dex(TWO, [9, 10], [(10_000, 1), (10_001, 1)], [(10_000, 11), (10_001, 11)], BIG)],
    "only one of three": [MAIN, dex(THREE, [10, 10, 10], [(10_000, 1), (10_001, 95), (10_002, 1)], [(10_001, 1000)], BIG)],
    "the sum of all is above its cap": [MAIN, dex(THREE, [10, 10, 10], [(10_000, 40), (10_001, 40), (10_002, 11)], [], 1000)],
    "the sum of all is at its cap": [MAIN, dex(THREE, [10, 10, 10], [(10_000, 40), (10_001, 40), (10_002, 10)], [], 1000)],
    "a price of 2^63 without trades": [MAIN, dex(TWO, [2**63, 1], [], [(10_000, 100)], BIG)],
    "a price of 2^63 with a trade": [MAIN, dex(TWO, [2**63, 1], [(10_000, 1)], [], BIG)],
    "an overflow": [MAIN, dex(TWO, [2**62, 1], [(10_000, 2)], [], 2**63 - 1)],
    "an overflow of the sum": [MAIN, dex(TWO, [2**62, 2**62], [(10_000, 1), (10_001, 1)], [], 2**63 - 1)],
    "a cap above 2^53": [MAIN, dex(ONE, [8_106_479_329_266_894], [(10_000, 1)], [(10_000, 2**53 + 1)], 2**63 - 1)],
    "the third DEX": [MAIN, dex(ONE, [10], [], [], BIG), dex(["abc:Q", "abc:P"], [10, 10], [(10_000, 95), (20_001, 95)], [
        (20_000, 1000), (20_001, 1000)], BIG, "abc")],
}


def drawn():
    """Rows around the two caps, by a fixed seed."""
    pick = random.Random(115)
    for number in range(80):
        count = pick.randint(1, 6)
        assets = pick.sample(["xyz:" + c for c in "ABCDEFGHIJ"], count)
        prices = [pick.randint(1, 10**pick.randint(1, 9)) for _ in assets]
        sizes = [(10_000 + i, pick.randint(0, 10**pick.randint(1, 8))) for i in range(count) if pick.random() < 0.8]
        worth = {asset: prices[asset - 10_000] * size for asset, size in sizes}
        caps = [(10_000 + i, max(0, worth.get(10_000 + i, 0) * 10 // 9 + pick.randint(-2, 3)))
                for i in range(count) if pick.random() < 0.7]
        total = max(0, sum(worth.values()) * 10 // 9 + pick.choice([-2, -1, 0, 1, 2, 10**6, 10**18]))
        yield f"drawn {number}", [MAIN, dex(assets, prices, sizes, caps, total, shape=pick.choice(["ring", "tree"]))]


# One changed byte each.
CONTROLS = [
    (0x2EEC9E2, 0x75, "the assets below their cap are listed"),
    (0x2EECA49, 0x04, "another stride of the names"),
    (0x4488729, 0x8D, "an asset at nine tenths of its cap is listed"),
    (0x44885C9, 0x28, "the price from another word of its row"),
]


def replies(image, of, patches=None):
    return [[name, rows, World(image, rows, patches).ask(rows[-1]["name"])] for name, rows in of]


def cases():
    yield from CASES.items()
    yield from drawn()


def rule(row, pdi):
    """The test as it is implemented in src/exchange/src/perp_caps.rs, for the count of each arm."""
    if "at_cap" in row:
        return "stored set"
    sizes, caps = dict(row["sizes"]), dict(row["caps"])
    total = sum(row["prices"][i] * sizes.get(pdi * 10_000 + i, 0) for i in range(len(row["assets"])))
    if total > int(row["total"] * 0.9) or total >= 2**63:
        return "sum above its cap"
    above = [i for i in range(len(row["assets"])) if pdi * 10_000 + i in caps and (
        row["prices"][i] >= 2**63 or row["prices"][i] * sizes.get(pdi * 10_000 + i, 0) > int(caps[pdi * 10_000 + i] * 0.9))]
    return "some asset above its cap" if above else "nothing above"


def main():
    image = X.load_image()
    found = replies(image, cases())
    text = "[\n" + ",\n".join(json.dumps(row, sort_keys=True) for row in found) + "\n]\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    arms = {}
    for name, rows, body in found:
        if not name.startswith("drawn"):
            print(f"{name}: {body}")
        else:
            arm = rule(rows[-1], len(rows) - 1)
            arms.setdefault(arm, []).append(json.loads(body))
            names = sorted(rows[-1]["assets"])
            require(arm != "sum above its cap" or json.loads(body) == names, name)
            require((arm == "nothing above") == (body == "[]"), name)
    for arm, bodies in sorted(arms.items()):
        print(f"drawn rows, {arm}: {len(bodies)}")
    world = World(image, CASES["the third DEX"])
    print("an unknown name:", world.ask("q"))
    print("ALL_DEXS:", world.ask("ALL_DEXS"))
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = replies(image, CASES.items(), {at: value}) == found[:len(CASES)]
        except (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
