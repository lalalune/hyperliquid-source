#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: the vault fields of webData2 and webData3 of node #115.

0x2b80e80 makes `leadingVaults` and `totalVaultEquity` for both. The webData2 reader 0x2b7d0a0 and
the webData3 closure 0x2a391b0 run whole on the same modelled vault table. Two lookups by address
are replaced, with their arguments checked: 0x4716be0 (perpetual account) and 0x4716cc0 (spot
balances). Every reader of the vaults, the entries and the values runs from #115 bytes.

    python3 -B vaults.py            # recompute and compare with vaults.jsonl and vaults.txt
    python3 -B vaults.py --write    # regenerate both
"""
import json
import random
import struct
import sys

import web_data2 as W2

V, X, T, R, require = W2.V, W2.X, W2.T, W2.R, W2.require
H = X.HEAP_BASE
TABLE, ENTRIES, TEXT, ACCOUNTS, BALANCES = (H + 0x60000 + 0x4000 * i for i in range(5))
FIND_BALANCES = 0x4716CC0
VAULT_ROW, ENTRY_ROW = 0xD0, 0x48
PRICE_AT = 0x4E0                                        # f64 of the first DEX


class Run(W2.Run):
    def vaults(self, c):
        mem = self.m.memory
        user = bytes.fromhex(c["user"])
        self.user_account = c["cash"]
        cash = {user: c["cash"], **{bytes.fromhex(v["key"]): v["cash"] for v in c["vaults"]}}
        held = {bytes.fromhex(v["key"]): v["held"] for v in c["vaults"] if v["held"]}
        at = {}
        for i, (key, amount) in enumerate(cash.items()):  # as in web_data2.py: no positions, cash at +0x48
            at[key] = ACCOUNTS + 0x80 * i
            mem.put_bytes(at[key], struct.pack("<4Q", 0, 8, 0, 0).ljust(0x48, b"\0") + struct.pack("<q", amount).ljust(0x38, b"\0"))
        rows = {}
        for i, (key, total) in enumerate(held.items()):  # token 1 must not count
            rows[key] = BALANCES + 0x100 * i
            mem.put_bytes(rows[key], struct.pack("<4Q", 2, rows[key] + 0x80, 0, 2))
            mem.put_bytes(rows[key] + 0x80, struct.pack("<8Q", 0, total, 0, 0, 1, 777_777_777, 0, 0))

        def find(where, table):
            def hook(m):
                require(m.regs[X.RDI] == where, "the table of the lookup")
                m.regs[X.RAX] = table.get(bytes(m.memory.bytes_at(m.regs[X.RSI], 20)), 0)
            return hook
        for target, hook in ((W2.FIND_ACCOUNT, find(V.DEXS + 0x60, at)), (FIND_BALANCES, find(V.EXCH + 0x3F0, rows))):
            self.m.calls[target] = self.m.slots[target] = hook
            self.m.real = self.m.real - {target}
        mem.write(V.DEXS + PRICE_AT, 8, struct.unpack("<Q", struct.pack("<d", c["price"]))[0])

        cap, head = len(c["vaults"]) + 1, c["head"]     # a ring sorted by address
        mem.put_bytes(TABLE, b"\0" * VAULT_ROW * cap)
        for i, v in enumerate(c["vaults"]):
            key, name = bytes.fromhex(v["key"]), v["name"].encode()
            text, entries = TEXT + 0x80 * i, ENTRIES + 0x200 * i
            mem.put_bytes(text, name)
            for j, (who, weight) in enumerate(v["entries"]):
                mem.put_bytes(entries + ENTRY_ROW * j, bytes.fromhex(who).ljust(0x18, b"\0")
                              + struct.pack("<d", weight).ljust(0x30, b"\0"))
            row = bytearray(VAULT_ROW)
            row[0:20] = key
            row[0x18:0x1C] = struct.pack("<I", v["mode"])
            row[0x38:0x50] = struct.pack("<3Q", len(name), text if name else 1, len(name))
            row[0x50:0x68] = struct.pack("<3Q", 0, 1, 0)
            n = len(v["entries"])
            row[0x68:0x88] = struct.pack("<4Q", n, entries if n else 8, 0, n)
            row[0x90:0x98] = struct.pack("<Q", 86400)
            row[0xA4:0xB8] = key
            row[0xB8:0xCC] = bytes.fromhex(v["leader"])
            row[0xCC] = v["closed"]
            mem.put_bytes(TABLE + VAULT_ROW * ((head + i) % cap), bytes(row))
        n = len(c["vaults"])
        mem.put_bytes(V.EXCH + 0x1588, struct.pack("<4Q", cap, TABLE, head, n))


def web_data2(img, c, patches=None):
    run = Run(img, patches)
    run.state(V.case(row=None, user=bytes.fromhex(c["user"])))
    run.dex([], [])
    run.vaults(c)
    run.fill_cell(bytes.fromhex(c["user"]))
    mem = run.m.memory
    mem.put_bytes(W2.VALUE, b"\0" * 0x248)
    run.m.run(W2.READER, {X.RDI: W2.VALUE, X.RSI: V.EXCH, X.RDX: V.USER_AT})
    require(0x2B80E80 in run.m.seen, "vault reader reached")
    run.heap.live[W2.VALUE] = 0x248
    return V.W.reply(run, W2.REPLY_TAG, struct.pack("<Q", W2.VALUE))


def web_data3(img, c, patches=None):
    """As `closure` of verify.py, with two DEXes: only the first one has vaults."""
    run = Run(img, patches)
    run.state(V.case(row=None, user=bytes.fromhex(c["user"])))
    run.dex([], [])
    mem = run.m.memory
    mem.put_bytes(V.DEXS + 0x510, b"\0" * 0x510)
    mem.write(V.DEXS + 0x510 + 8, 8, 8)
    mem.write(V.DEXS + 0x510 + 0x50, 8, 1)
    mem.write(V.EXCH + 0x1340, 8, 2)
    run.vaults(c)
    run.fill_cell(bytes.fromhex(c["user"]))
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.write(T.STATE + 0xB00, 8, V.EXCH)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(T.ARGS, struct.pack("<2Q", T.STATE, T.LABEL) + bytes.fromhex(c["user"]))
    mem.put_bytes(V.OUT, b"\0" * 0x68)
    run.m.run(V.CLOSURE, {X.RDI: V.OUT, X.RSI: T.ARGS})
    require(0x2B80E80 in run.m.seen, "vault reader reached")
    return V.body(run, mem.bytes_at(V.OUT, 0x50), mem.bytes_at(V.OUT + 0x50, 0x18))


def address(i):
    return bytes([i] + [0x5A] * 18 + [i ^ 0xFF]).hex()


ME, YOU = V.USER.hex(), V.OTHER.hex()


def vault(i, **kw):
    return {**dict(key=address(i), leader=YOU, closed=0, name=f"vault {i}", mode=0, cash=10_000_000, held=0,
                   entries=[]), **kw}


def drawn(rng):
    rows = []
    for i in sorted(rng.sample(range(1, 200), rng.randint(1, 5))):
        entries = sorted([who, rng.uniform(0, 1)] for who in (ME, YOU) if rng.random() < 0.8)
        rows.append(vault(i, leader=rng.choice((ME, YOU)), closed=rng.randint(0, 1), mode=rng.randint(0, 1),
                          cash=rng.randint(-10 ** 8, 10 ** 12), held=rng.choice((0, rng.randint(1, 10 ** 13))),
                          entries=entries))
    return dict(vaults=rows, price=rng.choice((1.0, 0.99987, 1.5)), head=rng.randint(0, len(rows)))


def cases():
    mine = [[ME, 1.0]]
    out = [
        ("no vault", {}),
        ("leader of two vaults and a closed one", {"vaults": [
            vault(3, leader=ME, name='a "b"'), vault(5, leader=ME, closed=1), vault(9, leader=ME, name="")]}),
        ("deposit", {"vaults": [vault(3, entries=mine)]}),
        ("deposit in a closed vault", {"vaults": [vault(3, closed=1, entries=mine)]}),
        ("deposit of another user", {"vaults": [vault(3, entries=[[YOU, 1.0]])]}),
        ("token 0 counts in cents of a micro-USD", {"vaults": [vault(3, cash=8_765_433, held=1_099, entries=[[ME, 0.25]])]}),
        ("a vault below zero does not count", {"vaults": [vault(3, cash=-5_000_000, entries=mine), vault(4, entries=mine)]}),
        ("each vault is truncated", {"vaults": [vault(i, cash=1, entries=[[ME, 0.75]]) for i in (3, 4, 5)]}),
        ("price", {"price": 0.5, "vaults": [vault(i, cash=3, entries=mine) for i in (3, 4)]}),
        ("a value above i64::MAX / 100", {"vaults": [vault(i, cash=(1 << 63) - 1, entries=mine) for i in (3, 4)]}),
        ("a saturated sum", {"vaults": [vault(i, cash=(1 << 63) - 1, entries=mine) for i in (3, 4, 5)]}),
        ("wrapped ring", {"head": 2, "vaults": [vault(i, leader=ME, entries=mine) for i in (3, 4, 5)]}),
        ("a user who is a vault", {"user": address(3), "vaults": [vault(3, entries=[[YOU, 1.0]])]}),
    ]
    base = dict(user=ME, cash=2_500_000, price=1.0, head=0, vaults=[])
    rng = random.Random(3921)
    out += [(f"drawn {i}", drawn(rng)) for i in range(28)]
    for user in (V.ZERO, V.W.SPECIAL_USER):             # replaced: the replies have no vaults
        me = user.hex()
        out.append((f"replaced user {me[:8]}", {"user": me, "vaults": [
            vault(3, leader=me), vault(5, leader=ME, entries=[[me, 1.0]])]}))
    return [(name, {**base, **c}) for name, c in out]


# 0x2b80e80 adds a value above u64::MAX / 100 without the price.
CONTROLS = [
    ("price +0x4e0 -> +0x4d8", {0x2B8129B: 0xD8}),
    ("the price for the values above the bound instead", {0x2B81282: 0x86}),
    ("closed +0xb4 -> +0xb5", {0x237049E: 0xB5, 0x23706B2: 0xB5}),
    ("saturated sum", {0x2B813D5: 0x7F}),
]


def main():
    img = X.load_image()
    off = img.offset(V.SPECIAL)
    V.W.SPECIAL_USER = bytes(img.blob[off:off + 20])
    drafts = cases()
    replies = [(web_data2(img, c), web_data3(img, c)) for _, c in drafts]
    require(all(status == 200 for pair in replies for status, _ in pair), "status")
    rows = [json.dumps({"name": name, **c, "web_data2": two[1], "web_data3": three[1]}, separators=(",", ":"), sort_keys=True)
            for (name, c), (two, three) in zip(drafts, replies)]
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    for label, patches in CONTROLS:
        changed = failed = 0
        for (_, c), reply in list(zip(drafts, replies))[:13]:
            try:
                changed += web_data2(img, c, patches) != reply[0]
            except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked):
                failed += 1
        require(changed and not failed, f"control {label}: {changed} changed, {failed} failed")
        lines.append(f"control {label}: {changed} of 13 replies change")
    lines.append(f"{len(rows)} vectors, {sum(len(c['vaults']) for _, c in drafts)} vaults, two replies each")
    files = {"vaults.jsonl": "\n".join(rows) + "\n", "vaults.txt": "\n".join(lines) + "\n"}
    for name, got in files.items():
        if "--write" in sys.argv[1:]:
            (V.HERE / name).write_text(got)
        require((V.HERE / name).read_text() == got, f"{name} differs")
    print("\n".join(lines))
    print("vaults: ok")


if __name__ == "__main__":
    main()
