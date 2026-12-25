#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: whose state webData2 and webData3 of node #115 show for the two replaced users.

0x2b7d0a0 (webData2) and the closure 0x2a391b0 (webData3) run whole, on one state in which a single
user, the holder, has cash, a position, a spot balance, an open order, a vault and a deposit. The
request names the zero user, the user at 0x7c93a9 or an ordinary one. The lazy cell 0x64fda20 holds
the user `STAND_IN`, as if 0x4230ba0 had drawn it. The lookups of accounts and orders are replaced,
as in holdings.py and vaults.py, and answer for the holder only.

    python3 -B replaced_user.py            # recompute and compare with replaced_user.tsv
    python3 -B replaced_user.py --write    # regenerate it
"""
import struct
import sys

import holdings as P
import vaults as D

V, W2, X, R, T, require = P.V, P.W2, P.X, P.R, P.V.T, P.V.require
STAND_IN, ORDINARY = V.OTHER, V.USER
CELL_READERS = {0x2B7CA30, 0x2B7D0A0, 0x2B807F0, 0x2B80E80, 0x2ED5B30}


def hold(run, holder, asked):
    """The rows of the holder, and the request of `asked`."""
    run.state(V.case(user=asked, key=holder, ledger=4200, agent=(holder, None), opt_out=[holder]))
    run.dex([(m[0].encode(), m[2], m[1]) for m in P.BUILT_IN], [])
    run.holdings({**P.BASE, "user": holder.hex(), "markets": P.BUILT_IN, "cash": 190_000_000,
                  "positions": [P.position(2, 1003, 10_000_000, leverage=7, markets=P.BUILT_IN)]})
    run.spot(P.TOKEN_ROWS, [[1, 12_345_678, 5_000, 987_654_321]], holder)
    run.asked = []

    def find(m):
        user = bytes(m.memory.bytes_at(m.regs[X.RSI], 20))
        run.asked.append(user)
        m.regs[X.RAX] = W2.ACCOUNT if user == holder else 0

    def collect(m):
        user = bytes(m.memory.bytes_at(m.regs[X.RCX], 20))
        run.asked.append(user)
        out = m.regs[X.RDI]
        rows = [P.order(0)] if user == holder else []
        R.frontend_open_orders(R.Builder(run.m, run.heap), out, [
            (coin.encode(), side, px, sz, oid, time, b"N/A", 0, 0.0, [], 0, reduce_only, b"Limit", orig, tif, None)
            for coin, side, px, sz, oid, time, reduce_only, orig, tif, _ in rows])
        m.regs[X.RAX] = out
    for target, hook in ((W2.FIND_ACCOUNT, find), (P.COLLECT, collect)):
        run.m.calls[target] = run.m.slots[target] = hook
        run.m.real = run.m.real - {target}
    # One vault that the holder leads and has a share of. Its account is the holder's: the value only has to show.
    mem, name = run.m.memory, b"mine"
    mem.put_bytes(D.TEXT, name)
    mem.put_bytes(D.ENTRIES, holder.ljust(0x18, b"\0") + struct.pack("<d", 1.0).ljust(0x30, b"\0"))
    row = bytearray(D.VAULT_ROW)
    row[0:20] = holder
    row[0x38:0x50] = struct.pack("<3Q", len(name), D.TEXT, len(name))
    row[0x50:0x68] = struct.pack("<3Q", 0, 1, 0)
    row[0x68:0x88] = struct.pack("<4Q", 1, D.ENTRIES, 0, 1)
    row[0x90:0x98] = struct.pack("<Q", 86400)
    row[0xA4:0xB8] = row[0xB8:0xCC] = holder
    mem.put_bytes(D.TABLE, bytes(row))
    mem.put_bytes(V.EXCH + 0x1588, struct.pack("<4Q", 1, D.TABLE, 0, 1))
    mem.write(V.DEXS + D.PRICE_AT, 8, struct.unpack("<Q", struct.pack("<d", 1.0))[0])


def prepared(img, holder, asked, patches):
    run = P.Run(img, patches)
    hold(run, holder, asked)
    run.fill_cell(asked)                                # otherwise a read of the cell stops the run
    return run


def web_data2(img, holder, asked, patches=None):
    run = prepared(img, holder, asked, patches)
    mem = run.m.memory
    mem.put_bytes(W2.VALUE, b"\0" * 0x248)
    run.m.run(W2.READER, {X.RDI: W2.VALUE, X.RSI: V.EXCH, X.RDX: V.USER_AT})
    run.heap.live[W2.VALUE] = 0x248
    return run.asked, *V.W.reply(run, W2.REPLY_TAG, struct.pack("<Q", W2.VALUE))


def web_data3(img, holder, asked, patches=None):
    run = prepared(img, holder, asked, patches)
    mem = run.m.memory
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.write(T.STATE + 0xB00, 8, V.EXCH)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(T.ARGS, struct.pack("<2Q", T.STATE, T.LABEL) + asked)
    mem.put_bytes(V.OUT, b"\0" * 0x68)
    run.m.run(V.CLOSURE, {X.RDI: V.OUT, X.RSI: T.ARGS})
    return run.asked, *V.body(run, mem.bytes_at(V.OUT, 0x50), mem.bytes_at(V.OUT + 0x50, 0x18))


def main():
    img = X.load_image()
    off = img.offset(V.SPECIAL)
    special = V.W.SPECIAL_USER = bytes(img.blob[off:off + 20])
    scan = V.W.Scan(img)
    readers = {fde[0] for _, _, fde in scan.refs(V.USER_CELL)}
    require(readers == CELL_READERS, f"readers of the cell: {sorted(map(hex, readers))}")
    require(img.blob.count(special[:8]) == 1, "one copy of the address at 0x7c93a9")
    rows = ["reply\tholder\tasked\tstatus\tbody"]
    for name, read in (("webData2", web_data2), ("webData3", web_data3)):
        def renamed(body, old, new):
            old, new = '"user":"0x' + old.hex(), '"user":"0x' + new.hex()
            require(body.count(old) == 1, f"{name}: the reply names the user of the request")
            return body.replace(old, new)
        seen, status, full = read(img, ORDINARY, ORDINARY)
        require(status == 200 and set(seen) == {ORDINARY}, f"{name}: ordinary user")
        _, _, empty = read(img, STAND_IN, ORDINARY)
        require(full != empty, f"{name}: the state shows")
        rows += [f"{name}\t{h.hex()}\t{ORDINARY.hex()}\t200\t{b}" for h, b in ((ORDINARY, full), (STAND_IN, empty))]
        for asked in (V.ZERO, special):
            for holder, expected in ((asked, empty), (STAND_IN, full)):
                seen, status, body = read(img, holder, asked)
                require(status == 200 and asked not in seen, f"{name}: the user of the request is not looked up")
                # The vault of the state has the address of the holder, which the reply shows.
                same = body
                if holder == STAND_IN:
                    same = body.replace('"address":"0x' + STAND_IN.hex(), '"address":"0x' + ORDINARY.hex())
                require(renamed(same, asked, ORDINARY) == expected, f"{name}: {asked.hex()[:8]}, holder {holder.hex()[:8]}")
                rows.append(f"{name}\t{holder.hex()}\t{asked.hex()}\t200\t{body}")
    # The two jumps to the read of the cell go to the next instruction: the user stays.
    kept = web_data2(img, V.ZERO, V.ZERO, {0x2B7D0F6: 0, 0x2B7D126: 0})
    require(V.ZERO in kept[0] and '"szi":"' in kept[2], "control: the zero user has its position without the jump")
    got = "\n".join(rows) + "\n"
    path = V.HERE / "replaced_user.tsv"
    if "--write" in sys.argv[1:]:
        path.write_text(got)
    require(path.read_text() == got, "replaced_user.tsv differs")
    print(f"the cell {V.USER_CELL:#x} is read in " + ", ".join(f"{va:#x}" for va in sorted(readers)))
    print(f"{len(rows) - 1} replies, 8 of them of replaced users; replaced user: ok")


if __name__ == "__main__":
    main()
