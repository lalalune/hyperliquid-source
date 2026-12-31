#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: `meta`, `allPerpMetas` and `webData2` of node #115 when a market of the main DEX is halted.

Reads the pinned ELF as data and interprets its instructions; nothing of it is executed.

- `meta` 0x297b760 and `allPerpMetas` 0x237b7f0 run on the registry of RE-012-i11361-deployed-dex-meta, with
  more markets on Main and with the halted set that the row of Main has at +0x4c8.
- `webData2` 0x2b7d0a0 runs from its entry to its return on the states of RE-015-i3921-web-data-state-115
  (`holdings.py`), with the same set on its DEX. Every run is repeated without it, and only `meta` may differ.
- Python answers the allocator, memcpy and memset, and in `webData2` two functions of #115: the collector of the
  open orders 0x2c6f300 and the lookup of the account 0x4716be0. halts.txt lists each with its calls.

    python3 -B halts.py            # recompute and compare with halts.json, halted-holdings.jsonl and halts.txt
    python3 -B halts.py --write    # regenerate the three files
"""
import collections
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("dex_meta", HERE.parent / "RE-012-i11361-deployed-dex-meta/verify.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
sys.path[:0] = [str(HERE), str(HERE.parent / "RE-015-i3921-web-data-state-115")]
import holdings as W  # noqa: E402
import stand_ins  # noqa: E402

X, R, require = M.X, M.R, M.require
HALTED, ASSET_ROW = 0x4C8, 0x20
WEB_CALL, WEB_SLOT = 0x2B7E706, 0x64E5090               # webData2 calls the projection through the slot
THREE = [("BTC", 40, 0, 5), ("ETH", 25, 0, 4), ('A"\\', 1, 0, 0)]
SIXTEEN = [("M%02d" % i, 1 + i, 0, i % 7) for i in range(16)]
# Sixteen IDs make a set of two levels. The seventh from below is the key of the root.
MANY = [0, 1, 3, 4, 5, 7, 8, 9, 11, 12, 13, 15, 10_000, 10_001, 20_000, 2**64 - 1]
CREATED = M.dex([M.asset("xyz:AA"), M.asset("xyz:B", 49, 1, 0)], halted=[0, 10_001])
TAKEN = collections.defaultdict(collections.Counter)    # the stand-ins of the runs without a changed byte
CASES = [  # name, markets of Main, its halted set, created DEXes
    ("no halted market", THREE, [], []),
    ("the first market", THREE, [0], []),
    ("the second market", THREE, [1], []),
    ("the last market", THREE, [2], []),
    ("every market", THREE, [0, 1, 2], []),
    ("an ID past the last market", THREE, [3], []),
    ("IDs of another DEX", THREE, [10_000, 10_001], []),
    ("the last market and other IDs", THREE, [2, 10_000, 2**64 - 1], []),
    ("a set of two levels", SIXTEEN, MANY, []),
    ("a created DEX whose set has the ID 0", THREE, [1], [CREATED]),
]
HOLDINGS = ("cross long and short", "built-in margin table", "drawn 1", "drawn 3", "drawn 5", "drawn 7")


def id_set(m, heap, ids):
    """BTreeSet<u64> {root, height, length}."""
    tree = R.btree(R.Builder(m, heap), R.SET_U64, sorted(ids), lambda key, _, entry: m.memory.write(key, 8, entry))
    return struct.pack("<3Q", *tree)


class World(M.World):
    def __init__(self, image, markets, halted, created, patches=None):
        super().__init__(image, [None, *created], patches)
        rows = self.block(ASSET_ROW * len(markets))
        for i, (name, *numbers) in enumerate(markets):
            self.b.string(rows + ASSET_ROW * i, name.encode())
            self.mem.put_bytes(rows + ASSET_ROW * i + 0x18, struct.pack("<IBB", *numbers))
        self.mem.put_bytes(self.rows, struct.pack("<3Q", len(markets), rows, len(markets)))
        self.mem.put_bytes(self.rows + HALTED, id_set(self.m, self.heap, halted))
        self.state_blocks = set(self.heap.live)
        if patches is None:
            stand_ins.watch(self.m, TAKEN["meta and allPerpMetas"])


def metas(image, case, patches=None):
    """The replies of meta and allPerpMetas."""
    return World(image, *case[1:], patches).meta(""), World(image, *case[1:], patches).all()


class Run(W.Run):
    """The run of holdings.py with a halted set on its one DEX."""
    halted = ()

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        if patches is None:
            stand_ins.watch(self.m, TAKEN["webData2"])

    def dex(self, markets, capped):
        super().dex(markets, capped)
        self.m.memory.put_bytes(W.V.DEXS + HALTED, id_set(self.m, self.heap, self.halted))


def web_data(image, case, halted, patches=None):
    """The reply of the whole webData2 reader."""
    plain, W.Run, Run.halted = W.Run, Run, halted
    try:
        status, body = W.one(image, case, patches)
    finally:
        W.Run = plain
    require(status == 200, "status")
    return body


def drafts():
    base, cases = W.BASE, dict(W.cases())
    out = [("no account, no halt", {**base, "markets": W.BUILT_IN}, []),
           ("no account, the first market", {**base, "markets": W.BUILT_IN}, [0]),
           ("no account, every market and another ID", {**base, "markets": W.BUILT_IN}, [0, 1, 2, 3, 10_000])]
    for name in HOLDINGS:
        case = cases[name]
        if case["tables"]:                              # hl-node has a meta for built-in margin tables only
            case = {**case, "markets": W.BUILT_IN, "tables": [], "positions": [
                [*row[:9], W.BUILT_IN[row[0]][2]] for row in case["positions"]]}
        held = [row[0] for row in case["positions"] if row[4]]
        require(held, "a position in a halted market")
        out.append((name + ", its first market", case, [held[0]]))
    return out


# One changed byte each.
CONTROLS = [
    (0x2F18559 + 3, 0xC0, "the halted set from another place"),
    (0x2F18585 + 4, 0x18, "the key after the one compared"),
    (0x2F185C0 + 2, 0x00, "a hit is no hit"),
    (0x2F18647 + 3, 0x38, "the hit is stored as onlyIsolated"),
    (0x2F187F1, 0x75, "the writer shows the flag of the markets that are not halted"),
]
FAILURES = (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit)


def main():
    image = X.load_image()
    off = image.offset(W.V.SPECIAL)
    W.V.W.SPECIAL_USER = bytes(image.blob[off:off + 20])
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    call = X.decode(lambda at, n: bytes(image.blob[image.offset(at):image.offset(at) + n]), WEB_CALL)
    where = WEB_CALL + 6 + struct.unpack_from("<i", image.blob, image.offset(WEB_CALL) + 2)[0]
    require(call.size == 6 and where == WEB_SLOT and image.relative()[WEB_SLOT] == M.PROJECT, "the call of webData2")
    lines.append(f"{WEB_CALL:#x} webData2 calls the slot {WEB_SLOT:#x} -> {M.PROJECT:#x}, as meta and allPerpMetas do")
    found = []
    for name, markets, halted, created in CASES:
        meta, everything = metas(image, (name, markets, halted, created))
        universe = json.loads(meta)["universe"]
        shown = [i for i, row in enumerate(universe) if row.get("isDelisted")]
        require(shown == [i for i in range(len(universe)) if i in halted], name)
        require(everything.startswith("[" + meta), "allPerpMetas has the same Main row")
        found.append(dict(case=name, markets=markets, halted=halted, dexes=[row["name"] for row in created],
                          meta=meta, all=everything))
        lines.append(f"{name}: halted {halted}, isDelisted at {shown}")
    rows, web = drafts(), []
    for name, case, halted in rows:
        body = web_data(image, case, halted)
        old, new = json.loads(web_data(image, case, [])), json.loads(body)
        require({**old, "meta": 0} == {**new, "meta": 0} and list(old) == list(new), "only meta differs")
        require(new["meta"]["universe"] == [{**row, "isDelisted": True} if i in halted else row
                                            for i, row in enumerate(old["meta"]["universe"])], "only the flag differs")
        web.append(body)
        lines.append(f"webData2, {name}: halted {halted}, isDelisted at {[i for i in halted if i < 4]}, nothing else differs")
    lines += [f"stand-ins of {name}: {stand_ins.words(taken)}" for name, taken in TAKEN.items()]
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        counts = []
        for want in ([(lambda case=case: metas(image, case, {at: value}), (row["meta"], row["all"]))
                      for case, row in zip(CASES, found)],
                     [(lambda row=row: web_data(image, *row[1:], {at: value}), body) for row, body in zip(rows, web)]):
            changed = failed = 0
            for reply, expected in want:
                try:
                    changed += reply() != expected
                except FAILURES:
                    failed += 1
            require(changed, "rejected: " + name)
            counts.append(f"of {len(want)} {changed} differ, {failed} fail")
        lines.append(f"control {at:#x}={value:#x}, {name}: meta: {counts[0]}; webData2: {counts[1]}")
    files = {
        "halts.json": json.dumps(found, indent=1) + "\n",
        "halted-holdings.jsonl": "".join(json.dumps(
            {"name": name, **case, "halted": halted, "body": body}, separators=(",", ":")) + "\n"
            for (name, case, halted), body in zip(rows, web)),
        "halts.txt": "\n".join(lines) + "\n",
    }
    for name, text in files.items():
        if "--write" in sys.argv[1:]:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
