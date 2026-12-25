"""Replay the named Bridge2 field through #115's Exchange arm and both writers."""

import argparse
import hashlib
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
spec = importlib.util.spec_from_file_location("checkpoint", BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

H, a, s, d, u, T, NIL = v.H, v.a, v.s, v.d, v.u, v.T, v.NIL
pair, pairs, require = v.pair, v.pairs, v.require
EMPTY, MAX = H("90"), H("cfffffffffffffffff")
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEY = ("exchange", 8)
ARM, READER = 0x2FD8E89, 0x30F5F90
EVENTS = (
    "Deposit",
    "InvalidatedWithdrawal",
    "RequestedWithdrawal",
    "FinalizedWithdrawal",
    "FinalizedValidatorSetUpdate",
    "RequestedValidatorSetUpdateEvent",
)


def word(byte):
    return s("0x" + ("%02x" % byte) * 32)


def event(b=6, t=7, tag=0, i=1, h=1):
    return a([bytes([b]), bytes([t]), s(EVENTS[tag]), bytes([i]), word(h)])


def request(addr, nonce):
    return a([u(addr), bytes([nonce])])


def tracker(name, rows=EMPTY, header=EMPTY):
    return a([s(name), header, rows])


def state(vote, sig=NIL, members=EMPTY, quorum=True):
    qst = d([(s("Q"), vote)]) if quorum else s("N")
    return a([qst, pair(vote, a([pair(word(3), sig), members]))])


def blank():
    head = H("92ca3f800000ca3e800000")
    return [
        tracker("D", EMPTY, head), EMPTY, EMPTY, H("ca3f800000"), EMPTY, NIL,
        tracker("S"), tracker("V"), EMPTY, tracker("K"), tracker("F"),
        H("01"), H("02"), H("c3"), s("b"),
    ]


def populated():
    fields = blank()
    sig = a([s("0x1"), s("0x123"), H("1c")])
    vote = state(a([u(2), H("09")]), members=pair(u(5), NIL))
    fields[0] = tracker("D", pair(event(), vote), H("92ca3f800000ca3e800000"))
    fields[1] = pair(event(i=2), a([u(5), H("05"), T]))
    fields[2] = a([a([T, event(i=3)])])
    fields[4] = pair(u(7), a([T, H("05"), H("00")]))
    fields[5] = T
    fields[6] = tracker("S", pair(request(4, 3), state(a([u(5), H("08")]), sig)))
    fields[7] = tracker("V", pair(request(5, 3), state(word(2))))
    fields[8] = pair(request(6, 3), T)
    fields[9] = tracker("K", pair(H("05"), state(NIL, sig)))
    fields[10] = tracker("F", pair(H("06"), state(NIL)))
    fields[14] = d([(s("c"), H("920102"))])
    return fields


def alternate():
    fields = blank()
    # The header carries two distinct NaN payloads. dvpd is a duration.
    fields[0] = tracker("d", EMPTY, H("92cb7ff0000000000001cbfff8000000001234"))
    fields[3] = H("cb8000000000000000")
    fields[4] = pairs([(u(9), H("93c00009")), (u(8), H("80"))])
    fields[6] = tracker("")
    fields[7] = tracker("é" * 16)
    fields[9] = tracker("k")
    fields[10] = tracker("f")
    fields[11:14] = [MAX, H("00"), H("c2")]
    return fields


def event_order():
    # The first five ordering decisions must distinguish b, t, e, i and h.
    fields = blank()
    keys = [
        event(2, 1, 0, 1, 1),
        event(1, 2, 0, 1, 1),
        *(event(1, 1, i, 0, 0) for i in range(5, 0, -1)),
        event(1, 1, 0, 2, 1),
        event(1, 1, 0, 1, 2),
        event(1, 1, 0, 1, 1),
    ]
    undecided = a([s("N"), EMPTY])
    fields[0] = tracker("D", pairs([(k, undecided) for k in keys]), H("920102"))
    fields[1] = pairs([(k, a([u(5), MAX, T])) for k in keys[:2] + keys[-3:]])
    fields[2] = a([a([T, k]) for k in keys[:2]])
    return fields


def vote_order():
    fields = blank()
    keys = [request(addr, n) for addr, n in [(4, 1), (3, 2), (3, 1)]]
    # Opposite first and last byte comparisons distinguish display order.
    high = s("0x01" + "00" * 31)
    low = s("0x" + "00" * 31 + "ff")
    voters = pairs([(word(0xDE), NIL), (high, NIL), (low, NIL)])
    members = pairs([(u(8), NIL), (u(7), NIL)])
    undecided = a([s("N"), EMPTY])
    deposits = [(keys[0], a([voters, members])), (keys[1], H("929090")), (keys[2], H("929090"))]
    fields[0] = tracker("D", pair(event(), a([s("N"), pairs(deposits)])), H("920102"))
    votes = a([s("N"), pairs([(k, H("929090")) for k in keys])])
    fields[6] = tracker("S", pairs([(k, votes if i == 0 else undecided) for i, k in enumerate(keys)]))
    hashes = pairs([(high, H("929090")), (low, H("929090"))])
    fields[7] = tracker("V", pairs([(k, a([s("N"), hashes]) if i == 0 else undecided) for i, k in enumerate(keys)]))
    fields[8] = pairs([(k, T) for k in keys])
    fields[9] = tracker("K", pairs([(MAX, undecided), (H("00"), undecided)]))
    fields[10] = tracker("F", pairs([(H("7f"), undecided), (H("01"), undecided)]))
    return fields


def limits():
    fields = blank()
    fields[3] = H("cb0000000000000001")
    fields[4] = pairs([
        (u(k + 1), a([T if k & 4 else NIL, H("01") if k & 2 else H("00"), MAX if k & 1 else H("00")]))
        for k in reversed(range(8))
    ])
    fields[5] = s("1999-12-31T23:59:60.123456789")
    sig = a([s("0x0"), word(0xFF), H("ccff")])
    fields[9] = tracker("K", pair(MAX, state(NIL, sig, quorum=False)))
    rows = [a([bytes([k]), a([s("N"), EMPTY])]) for k in range(15, 0, -1)]
    rows.append(a([H("00"), state(NIL, quorum=False)]))
    fields[10] = tracker("F", H("dc0010") + b"".join(rows))
    fields[11:13] = [H("ce00010000"), MAX]
    fields[14] = d([(s("c"), a([MAX, H("00")]))])
    return fields


def edits(base):
    # Express named corruptions as byte edits, so a failing case is reproducible
    # independently of the positional input builder. Edits are single-site.
    def at(key, old, new, last=False):
        before = s(key) + old
        pos = base.rindex(before) if last else base.index(before)
        return pos + len(s(key)), old, new

    yield "truncated", len(base) - 1, base[-1:], b""
    yield "wrong-header", 0, H("8f"), H("9f")
    yield "negative-duration", *at("dvpd", H("cb3ff0000000000000"), H("cbbff0000000000000"))
    yield "infinite-duration", *at("dvpd", H("cb3ff0000000000000"), H("cb7ff0000000000000"))
    yield "nan-duration", *at("dvpd", H("cb3ff0000000000000"), H("cb7ff8000000000001"))
    yield "negative-balance", *at("bal", H("01"), H("ff"))
    yield "integer-flag", *at("oaw", H("c3"), H("01"))
    yield "reserve-tag", *at("r", H("81a163"), H("81a161"))
    yield "event-tag", *at("e", s("Deposit"), s("deposit"))
    request_key = d([(s("u"), u(6)), (s("n"), H("03"))])
    repeated = H("92") + a([request_key, T])
    yield "duplicate-request", *at("finished_withdrawal_to_time", H("91"), repeated)
    yield "nonempty-hvs", *at("hvs", EMPTY, pair(u(1), NIL), True)
    yield "nonnull-unit", *at("Q", NIL, s("x"), True)
    yield "oversize-v", *at("v", H("1c"), H("cd0100"))
    yield "oversize-r", *at("r", s("0x1"), s("0x" + 65 * "f"))
    yield "bad-hex", *at("s", s("0x123"), s("0x12z"))
    yield "short-hash", *at("h", word(1), s("0x1"))
    yield "quorum-tag", *at("qst", H("81a151"), H("81a152"))
    yield "wrong-hsc", *at("hsc", EMPTY, H("9101"))
    yield "bad-time", *at("lfd", T, s("2024-02-30T03:04:05"))
    yield "invalid-utf8", *at("name", s("D"), H("a1ff"))
    yield "duplicate-balance", base.index(s("oaw")), s("oaw"), s("bal")
    yield "duplicate-quorum", *at("qst", H("81a151"), H("82a151c0a151"))
    undecided = d([(s("qst"), s("N")), (s("vts"), EMPTY)])
    yield "duplicate-epoch", *at("i", H("919205"), H("929205") + undecided + H("9205"))
    yield "widened-balance", *at("bal", H("01"), H("cc01"))
    yield "leading-zero", *at("r", s("0x1"), s("0x01"))
    yield "empty-hvs-map", *at("hvs", EMPTY, H("80"), True)
    yield "default-stat", *at("nv", H("05"), H("00"))
    yield "lower-precision", *at("dvpd", H("cb3ff0000000000000"), H("ca3f800000"))
    yield "long-map", 0, H("8f"), H("de000f")
    yield "binary-user", *at("user", s("0x" + "02" * 20), u(2))
    yield "as-bin", *at("name", s("S"), H("c40153"))
    yield "unknown-default", base.index(s("oaw")), s("oaw"), s("OAW")


# From the Bridge2 named branch. Each row selects the instruction using
# r14, the direct value call, the RIP-relative key and its length load.
# Some key loads are inside a child helper rather than the caller.
MEMBERS = (
    (0x5AFB9E4, 0x5AFB9EE, 0x5AFB9CA, 0x5AFB9D1),
    (0x5AFBA1E, 0x5AFBB3D, 0x5AFBA00, 0x5AFBA07),
    (0x5AFBB72, 0x5AFBB7C, 0x5AFBB54, 0x5AFBB5B),
    (0x5AFBBB0, 0x5AFBBBC, 0x5AFBB92, 0x5AFBB99),
    (0x5AFBBF0, 0x5AFBBFD, 0x5AFBBD2, 0x5AFBBD9),
    (0x5AFBC0C, 0x5AFBC19, 0x5B68694, 0x5B6869B),
    (0x5AFBC28, 0x5AFBC35, 0x5B6B1A1, 0x5B6B1A8),
    (0x5AFBC44, 0x5AFBC51, 0x5B68D91, 0x5B68D98),
    (0x5AFBC60, 0x5AFBC6D, 0x5B6850E, 0x5B68515),
    (0x5AFBC7C, 0x5AFBC89, 0x5B68ED1, 0x5B68ED8),
    (0x5AFBC98, 0x5AFBCA5, 0x5B69351, 0x5B69358),
    (0x5AFBCB4, 0x5AFBCCD, 0x5AFBCBB, 0x5AFBCC5),
    (0x5AFBCDC, 0x5AFBCE9, 0x5B6B10E, 0x5B6B118),
    (0x5AFBCF4, 0x5AFBD0D, 0x5AFBCFB, 0x5AFBD05),
    (0x5AFBD1E, 0x5AFBD21, 0x5B6AA94, 0x5B6AA9B),
)


def members(im):
    def data(at, n):
        off = im.offset(at)
        return im.blob[off : off + n]

    def raw(op):
        return data(op.va, op.next - op.va).hex()

    rows = [
        "index\tname\toffset\tload_va\tload\tcall_va\tcall\ttarget"
        "\tkey_va\tkey_lea\tlen_va\tlen_mov\ttext_va\ttext"
    ]
    for i, pcs in enumerate(MEMBERS):
        load, call, key, size = (v.X.decode(data, pc) for pc in pcs)
        require(im.fde(load.va)[0] == im.fde(call.va)[0] == 0x5AFB950, "member caller")
        require(call.op == "call", "member call")
        im.exact_fde(call.target)
        require(im.fde(key.va)[0] == im.fde(size.va)[0] in (call.target, 0x5AFB950), "key FDE")
        require(load.op in ("mov", "movsd", "lea"), "member instruction")
        if load.b == ("r", v.X.R14):
            offset = 0
        else:
            require(load.b[:3] == ("m", v.X.R14, None), "member operand")
            offset = load.b[4]
        require(key.op == "lea" and key.b[:3] == ("m", None, None), "key address")
        require(size.op == "mov" and size.b[0] == "i" and 0 < size.b[1] <= 32, "key length")
        address = key.b[4]
        name = data(address, size.b[1])
        fields = [i, name.decode("ascii"), hex(offset), hex(load.va), raw(load), hex(call.va),
                  raw(call), hex(call.target), hex(key.va), raw(key), hex(size.va), raw(size),
                  hex(address), name.hex()]
        rows.append("\t".join(map(str, fields)))
    return ("\n".join(rows) + "\n").encode()


def anchors(im):
    def data(at, n):
        off = im.offset(at)
        return im.blob[off : off + n]

    def same(pc, hex_bytes):
        expected = H(hex_bytes)
        require(data(pc, len(expected)) == expected, hex(pc))

    def relative(pc, opcode, target):
        same(pc, opcode)
        end = pc + len(H(opcode)) + 4
        require(end + struct.unpack("<i", data(end - 4, 4))[0] == target, hex(pc))

    for pc in (0x2FD7260, READER, 0x5480950, 0x5481900, 0x56782B0, 0x5AFB950):
        start, end = im.exact_fde(pc)
        print(f"FDE [{start:#x},{end:#x})")
    table = 0x655820
    require(table + struct.unpack("<i", data(table + 4 * KEY[1], 4))[0] == ARM, "Exchange table")
    require(im.fde(ARM)[0] == 0x2FD7260, "Exchange arm")
    same(0x2FD8E97, "488dbc24380b0000")
    relative(0x2FD8EA4, "e8", READER)
    same(0x2FD8EE2, "bac0010000488db424600b0000")
    same(0x2FD8F0C, "4c89b42490420000")
    same(0x2FD8F3B, "bac0010000488dbc24b8420000")
    for pc, layout, off in ((0x5480F0E, "compact", 0xBA0), (0x5481EBE, "expanded", 0x1710)):
        relative(pc, "e8", 0x56782B0)
        require(v.offset(im, v.EXCHANGE[8], layout) == off, "writer source")
    relative(0x56782C1, "488d35", 0x9295FB)
    same(0x56782C8, "ba07000000")
    require(data(0x9295FB, 7) == b"bridge2", "writer key")
    relative(0x56782EC, "e9", 0x5AFB950)
    same(0x5AFB960, "4989f6")
    same(0x5AFB97C, "ba0f000000")
    relative(0x5AFB981, "e8", 0x57CE100)


def read(reader, raw):
    # Do not overlap the one-entry reader's data and MapAccess scratch.
    require(len(s("bridge2")) + len(raw) <= 0x1000, "reader input bound")
    r = v.read(reader, *KEY, raw)
    require(r.arm == ARM and (0x2FD8EA4, READER) in r.calls, "reader dispatch")
    return r


def emit(reader, raw):
    r = read(reader, raw)
    require(r.status == "accepted" and not r.left, "incomplete read")
    material = r.m.memory.bytes_at(r.frame + 0x4290, 0x1E8)
    require(material == r.m.memory.bytes_at(r.frame + 0xB38, 0x1E8), "arm copy")
    require(r.m.heap.next < v.X.HEAP_BASE + 0x170000, "writer heap bound")
    outputs = []
    for layout, call in (("compact", 0x5480F0E), ("expanded", 0x5481EBE)):
        trace = []
        frame = v.write_frame(reader, {KEY: material}, r.m.memory, layout, trace)
        (row,) = (item for item in trace if (item["scope"], item["index"]) == KEY)
        require(row["target"] == "0x56782b0" and row["call"] == hex(call), "writer dispatch")
        lo, hi = row["begin"], row["end"]
        require(frame[lo - 8 : lo] == s("bridge2") and frame[lo] == 0x8F, "named header")
        outputs.append(frame[lo:hi])
    require(outputs[0] == outputs[1], "writers diverged")
    return outputs[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    def save(name, content):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, f"fixture mismatch {name}")

    print(HERE.name, "Linux x86-64 #115", SHA256)
    im = v.X.load_image(expected=SHA256)
    anchors(im)
    member_rows = members(im)
    save("members.tsv", member_rows)
    names = [r.split("\t")[1] for r in member_rows.decode().splitlines()[1:]]
    require(len(names) == len(set(names)) == 15, "Bridge2 key count")
    v.trackers._psllq(im)
    v.thread_state(im)
    v.emulate.READERS[8] = READER
    reader = v.maps.Reader(im)
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    for name, make in (
        ("populated", populated),
        ("alternate", alternate),
        ("events", event_order),
        ("votes", vote_order),
        ("limits", limits),
    ):
        raw = a(make())
        out = emit(reader, raw)
        require(out != raw and emit(reader, out) == out, name + " canonical replay")
        cursor = 1
        for member in names:
            key = s(member)
            cursor = out.index(key, cursor) + len(key)
        save(name + "-8.rmp", out)
        if name in ("populated", "alternate"):
            rows.append("\t".join([name, "exchange", "8", "bridge2", raw.hex(), out.hex(), NIL.hex()]))
        print(name, "input", len(raw), "both writers", len(out), hashlib.sha256(out).hexdigest())
    save("replay.tsv", ("\n".join(rows) + "\n").encode())
    wrong = read(reader, NIL)
    require(wrong.status == "returned" and wrong.error[0] == 6, "wrong-type")
    # All named controls use one edit to the same writer output, so a
    # well-framed outer record cannot hide a permissive nested reader.
    base = (HERE / "populated-8.rmp").read_bytes()
    stat = H("82") + s("ms") + T + s("nv") + H("05")
    corrected = {
        "default-stat": base.replace(stat, H("81") + s("ms") + T),
        "unknown-default": base.replace(s("oaw") + H("c3"), s("oaw") + H("c2")),
    }
    require(all(out != base for out in corrected.values()), "control output anchors")
    rewrites = {
        "widened-balance", "leading-zero", "empty-hvs-map", "lower-precision",
        "long-map", "binary-user", "as-bin", *corrected,
    }
    controls = ["case\toffset\tbefore\tafter\treader\tremaining"]
    count = 0
    for name, off, old, new in edits(base):
        require(base[off : off + len(old)] == old, name + " anchor")
        changed = base[:off] + new + base[off + len(old) :]
        if name in rewrites:
            out = emit(reader, changed)
            require(out != changed and out == corrected.get(name, base), name + " rewrite")
            result, left = "rewrite", 0
            count += 1
        else:
            r = read(reader, changed)
            require(r.status in ("rejected", "returned") and r.error is not None, name)
            result, left = "error-" + str(r.error[0]), r.left
        controls.append(f"{name}\t{off}\t{old.hex()}\t{new.hex() or '-'}\t{result}\t{left}")
    require(count == len(rewrites), "rewrite control count")
    save("controls.tsv", ("\n".join(controls) + "\n").encode())
    print(
        "5 inputs, 5 rereads,", 20 + 2 * count, "writer runs,",
        len(controls) - 1 - count, "named refusals, 1 wrong-type refusal,", count, "rewrites",
    )


if __name__ == "__main__":
    main()
