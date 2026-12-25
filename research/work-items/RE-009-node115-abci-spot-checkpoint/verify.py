"""RE-009 #3923. Interpret the #115 Exchange spot_books reader and both named writers.

The only inputs are synthetic MessagePack and the authenticated, read-only #115
ELF. No target machine code is executed. No Rust output is used as an oracle.
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
spec = importlib.util.spec_from_file_location("typed_checkpoint", CORE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
H, s, d, a, u, pairs, pair = v.H, v.s, v.d, v.a, v.u, v.pairs, v.pair
require = v.require
NIL, FALSE, TRUE, EMPTY = v.NIL, H("c2"), H("c3"), H("90")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEY = ("exchange", 2)
ARM, READ_CALL, READ, BOOK = 0x2FD8620, 0x2FD864F, 0x2F72BA0, 0x325B610
WRITERS = {"compact": (0x5480DF2, 0x3AD8), "expanded": (0x5481DA2, 0x4648)}
FS = ((0x46FE964, 0x46FE970, 0x46FE975), (0x470C801, 0x470C80D, 0x470C811, 0x470C81A))
MEMCPY = 0x64DF508
MAX = (1 << 64) - 1


def number(n):
    # Exercise long input markers. The writer chooses its own integer width.
    if n < 0:
        return b"\xd3" + struct.pack(">q", n)
    return bytes([n]) if n < 128 else b"\xcf" + struct.pack(">Q", n)


def record(**members):
    return d([(s(key), value) for key, value in members.items()])


def cloid(seed):
    return H("c410") + bytes(range(seed, seed + 16))


def book(halfs=H("9291909190"), ids=EMPTY, clients=H("9190"), slab=H("93900000"),
         asset=H("01"), users=EMPTY, px=H("02"), size=H("03")):
    return a([halfs, ids, clients, slab, asset, users, px, size])


def halves(levels, other=EMPTY):
    return a([a([levels]), a([other])])


def slab(entries):
    return a([a(entries), number(len(entries)), number(len(entries) + 1)])


def core(side="A", limit=2, **fields):
    return record(**fields, s=s(side), l=number(limit))


def occupied(desc, tif, oid, **fields):
    return record(o=record(**fields, u=u(4), t=tif, c=desc, o=number(oid)))


def trigger(side="A", market=False, stop="tp"):
    return a([core(side), a([TRUE if market else FALSE, H("08"), s(stop)])])


def user(**fields):
    return pair(u(3), record(**fields))


def populated():
    pk = lambda rate, oid: a([number(rate), number(oid)])
    priorities = pairs([(pk(3, 9), H("01")), (pk(4, 6), H("00")), (pk(3, 2), H("02"))])
    queue = a([a([v.T, pk(4, 6)]), a([s("1970-01-01T00:00:00"), pk(3, 9)])])
    level = a([H("00"), H("02"), priorities, queue, H("00"), H("920603")])
    side1 = pairs([(number(-2), level), (number(-3), record(s=H("920301")))])
    side2 = pair(H("7f"), record(s=H("920901")))
    forward = pairs([(H("09"), cloid(0xA1)), (H("02"), cloid(0x10))])
    reverse = pairs([(cloid(0xA1), H("09")), (cloid(0x10), H("02"))])
    clients = a([pairs([(u(4), a([forward, reverse])), (u(1), H("929090"))])])
    details = core("B", 65536, t=number(999), S=H("02"), r=TRUE, R=H("939202010304"),
                   d=record(twapSlice=number(MAX)), c=cloid(0xA1),
                   b=a([u(5), H("10"), a([a([u(6), H("11")])])]))
    orders = slab([
        occupied(details, s("Gtc"), 9, p=H("00"), n=H("01"), i=TRUE, r=H("02"), O=H("03"),
                 P=number((1 << 32) - 1)),
        occupied(core(), NIL, 2),
        record(v=H("09")),
    ])
    pending = pairs([
        (H("09"), record(s=trigger("B", True, "sl"))),
        (H("06"), record(t=a([H("04"), H("05"), core(), record(Pct=H("0d"))]))),
        (H("03"), record(s=trigger())),
        (H("04"), record(t=record(c=core(), r=record(Px=H("07"))))),
    ])
    users = pairs([(u(4), record(b=H("9403010203"), r=H("93020302"), U=pending)), (u(1), H("80"))])
    return a([book(halves(side1, side2), H("92920900920201"), clients, orders,
                   number(256), users, number(65535), number(128))])


def alternate():
    order = occupied(core(S=H("00"), R=record(p=H("00")), b=a([u(2), H("00")])),
                     s("Ioc"), 0, P=H("00"))
    first = book(slab=slab([order]), asset=H("00"), users=user(u=pair(H("0b"), trigger())),
                 px=number(MAX), size=H("00"))
    second = book(asset=number(MAX), px=H("01"), size=number(MAX))
    return a([first, second])


def variants():
    # Use long reader aliases for every variant. Recover the short tags by
    # interpreting the writer. This includes the suppressed limit variant.
    names = ("limit", "market", "takeProfitMarket", "takeProfitLimit", "stopMarket",
             "stopLimit", "closeForVaultWithdrawal", "spotDustConversion",
             "borrowLendLiquidation", "twapSlice", "trailingStopMarket")
    entries = []
    for i, name in enumerate(names):
        desc = record(twapSlice=H("0a")) if name == "twapSlice" else s(name)
        entries.append(occupied(core(d=desc), number(i % 5), i))
    return a([book(slab=slab(entries))])


def signed():
    limits = [1, -1, -32, -33, -128, -129, -32768, -32769, -(1 << 31), -(1 << 31) - 1,
              -(1 << 63), (1 << 63) - 1]
    return a([book(halfs=halves(pairs([(number(i), record(s=H("920000"))) for i in limits])))])


def controls():
    # These are wrong-type, out-of-range, malformed, duplicate and variant
    # controls. All should be rejected by the #115 reader itself.
    return {
        "bool": TRUE,
        "nil": NIL,
        "missing": H("9180"),
        "truncated": a([book()])[:-1],
        "halfs-count": a([book(halfs=H("919190"))]),
        "zero-key": a([book(halfs=halves(pair(H("00"), record(s=H("920101")))))]),
        "wide-key": a([book(halfs=halves(pair(number(1 << 63), record(s=H("920101")))))]),
        "zero-price": a([book(px=H("00"))]),
        "negative-price": a([book(px=H("ff"))]),
        "negative-size": a([book(size=H("ff"))]),
        "duplicate-oid": a([book(ids=H("92920102920103"))]),
        "duplicate-priority": a([book(halfs=halves(pair(H("01"), record(
            p=H("9292920305049292030502"), s=H("920101")))))]),
        "long-vacancy-tag": a([book(slab=slab([record(Vacant=H("00"))]))]),
        "long-order-tag": a([book(slab=slab([record(Occupied=H("80"))]))]),
        "unknown-side": a([book(slab=slab([occupied(core("Q"), NIL, 1)]))]),
        "unknown-tif": a([book(slab=slab([occupied(core(), H("05"), 1)]))]),
        "unknown-description": a([book(slab=slab([occupied(core(d=H("0b")), NIL, 1)]))]),
        "priority-overflow": a([book(slab=slab([occupied(core(), NIL, 1, P=number(1 << 32))]))]),
        "swapped-trigger-tag": a([book(users=user(U=pair(H("01"), record(t=trigger()))))]),
    }


def anchors(im):
    v.check_fields(im)

    def raw(va, n):
        off = im.offset(va)
        return bytes(im.blob[off:off + n])

    table = 0x655820
    require(table + struct.unpack("<i", raw(table + 8, 4))[0] == ARM, "reader arm")
    require(im.fde(ARM)[0] == 0x2FD7260, "Exchange arm FDE")
    for va in (READ, 0x38AA820, BOOK, 0x52F2950, 0x5914E80):
        begin, end = im.exact_fde(va)
        print("FDE", hex(begin), hex(end), hashlib.sha256(raw(begin, end - begin)).hexdigest())
    for va, dst in ((READ_CALL, READ), (0x2F72E28, 0x38AA820), (0x38AA8E6, BOOK),
                    (0x5480DF2, 0x52F2950), (0x5481DA2, 0x52F2950), (0x52F2A79, 0x5914E80)):
        instruction = v.X.decode(raw, va)
        require(instruction.op == "call" and instruction.target == dst, "direct call")
        print("call", hex(va), raw(va, 5).hex(), hex(dst))
    for va, expected in (
        (0x7C61AD, b"Books"), (0x938045, b"Books"),
        (0x2FD863F, H("488dbc24380b0000")),  # return scratch +0xb38
        (0x2FD8664, H("488d9424400b0000")),  # success payload +0xb40
        (0x2FD8687, H("0f29842420020000")),  # 16 bytes to +0x220
        (0x2FD8693, H("4889842430020000")),  # 8 bytes to +0x230
        (0x38AA88F, H("4c8b25724cc302")),    # load memcpy into r12
        (0x38AA8B4, H("ba20010000")),        # copy 288 bytes
        (0x52F2A8C, H("4981c420010000")),    # advance by 288 bytes
    ):
        require(raw(va, len(expected)) == expected, hex(va))
        print("bytes", hex(va), expected.hex())
    for layout, (_, offset) in WRITERS.items():
        require(v.offset(im, v.EXCHANGE[2], layout) == offset, layout + " source")


def reader_for(im):
    v.trackers._psllq(im)
    v.THREAD_OPS += FS
    v.thread_state(im)
    v.emulate.READERS[2] = READ
    reader = v.maps.Reader(im)
    require(reader.syms[MEMCPY] == "memcpy", "GOT memcpy relocation")

    # The vector visitor loads memcpy into r12 at 0x38aa88f before the
    # first indirect call through that register. Bind its existing model
    # before entry, instead of waiting for a call through a memory operand.
    class Machine(reader._machine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            libc = v.emulate.base.LIBC
            target = 0x7600002000 + 16 * list(libc).index("memcpy")
            self.memory.statics[MEMCPY] = target
            self.slots[target] = libc["memcpy"]

    reader._machine = Machine
    return reader


def visit(reader, data):
    require(len(s("spot_books")) + len(data) < 4096, "one-entry harness data bounds")
    res = v.read(reader, *KEY, data)
    require(res.arm == ARM and (READ_CALL, READ) in res.calls, "Exchange spot_books dispatch")
    return res


def project(reader, data):
    res = visit(reader, data)
    require(res.status == "accepted" and not res.left, f"read failed {res.status}, {res.left} left")
    mem = res.m.memory
    require(mem.read(res.frame + 0xB38, 1) == 9, "helper Ok tag")
    vector = mem.bytes_at(res.frame + 0x220, 24)
    require(vector == mem.bytes_at(res.frame + 0xB40, 24), "vector copy")
    capacity, addr, count = struct.unpack("<QQQ", vector)
    require(count == data[0] & 15 and count <= capacity, "vector count")
    require(res.calls.count((0x38AA8E6, BOOK)) == count, "book reader visits")
    if count:
        require(res.m.heap.size[addr] >= 288 * count, "book allocation")
    require(res.m.heap.next < v.X.HEAP_BASE + 0x170000, "writer copies all allocations")
    results = []
    for layout, (call, _) in WRITERS.items():
        trace = []
        frame = v.write_frame(reader, {KEY: vector}, mem, layout, trace)
        row = next(r for r in trace if (r["scope"], r["index"]) == KEY)
        require(row["call"] == hex(call) and row["target"] == "0x52f2950", "wrong writer call")
        begin, end = row["begin"], row["end"]
        header = s("spot_books")
        require(frame[begin - len(header):begin] == header and begin < end, "field bounds")
        results.append(frame[begin:end])
    require(results[0] == results[1], "named writers disagree")
    return results[0]


def main():
    image = v.X.load_image()
    require(v.X.SHA256 == TARGET, "node #115")
    print("RE-009 #3923 node #115", TARGET)
    anchors(image)
    reader = reader_for(image)
    files = {}
    cases = {"populated": populated(), "alternate": alternate(), "variants": variants(),
             "signed": signed(), "empty": EMPTY}
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    refused = controls()
    for name, raw in cases.items():
        encoded = project(reader, raw)
        require(project(reader, encoded) == encoded, "reread/rewrite " + name)
        require((raw == encoded) == (name == "empty"), "unexpected canonical input")
        print(name, len(raw), "to", len(encoded), hashlib.sha256(encoded).hexdigest())
        files[name + "-2.rmp"] = encoded
        wrong = refused["nil" if name == "alternate" else "bool"]
        rows.append("\t".join((name, "exchange", "2", "spot_books", raw.hex(), encoded.hex(), wrong.hex())))

    # A present U wins even if u disagrees. The writer regenerates u from
    # the fixed trigger subset. Without U, legacy input populates both maps.
    conflict = a([book(users=user(U=pair(H("01"), record(s=trigger())), u=pair(H("01"), trigger("B"))))])
    resolved = project(reader, conflict)
    require(resolved == project(reader, a([book(users=user(u=pair(H("01"), trigger())))])), "legacy merge")
    require(resolved == project(reader, resolved), "legacy reread")
    print("conflicting legacy value", len(conflict), "to", len(resolved), hashlib.sha256(resolved).hexdigest())
    rows.append("\t".join(("legacy", "exchange", "2", "spot_books", conflict.hex(), resolved.hex(), TRUE.hex())))
    files["replay.tsv"] = ("\n".join(rows[:3]) + "\n").encode()
    files["additional.tsv"] = ("\n".join([rows[0], *rows[3:]]) + "\n").encode()
    errors = ["case\tinput\tstatus\ttag\tremaining"]
    for name, raw in refused.items():
        res = visit(reader, raw)
        require(res.status in ("returned", "rejected") and res.error is not None,
                name + " unexpected outcome " + res.status)
        row = [name, raw.hex(), res.status, str(res.error[0]), str(res.left)]
        print("refused", name, res.status, "tag", res.error[0], "remaining", res.left)
        errors.append("\t".join(row))
    files["refused.tsv"] = ("\n".join(errors) + "\n").encode()
    for name, data in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, "changed " + name)
    print("OK", len(cases), "value files + legacy projection,", len(refused), "target refusals")


if __name__ == "__main__":
    main()
