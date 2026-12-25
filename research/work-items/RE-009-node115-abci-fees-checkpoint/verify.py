"""RE-009 #3923: replay two named Locus children against Linux x86-64 #115.

Static only. Import the sibling interpreter by path so the shared packet and
tools stay unchanged. The writer helper models unrelated siblings. Only the
selected child and its bytes are evidence here.
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "typed", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
)
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
X, require = v.X, v.require
H, s, u, T, NIL = v.H, v.s, v.u, v.T, v.NIL
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# The map visitor's scratch word, copy extent and actual reader callee.
SLOTS = {3: (0xC70, 400, 0x3393070), 8: (0xC70, 336, 0x3309630)}
# Map arm, reader call, tail copy setup, stored value, delegated writer.
ARMS = {
    3: (0x332CF72, 0x332CF8D, 0x332CFEE, 0x1AE0, 0x56795D0),
    8: (0x332D33A, 0x332D355, 0x332D3B4, 0x1840, 0x5674790),
}
LAYOUTS = {"compact": (0x5480950, {3: 0x7D8, 8: 0x670}),
           "expanded": (0x5481900, {3: 0x1348, 8: 0x670})}
# The fee users and backstop table use an initialized thread state.
TLS = ((0x470BCC4, 0x470BCD0, 0x470BCD5), (0x470DF45, 0x470DF50, 0x470DF54), (0x3000C93,))
COMPARE = {0x549A4C7: H("f20fc2ca04"), 0x549A4E7: H("f20fc2c104")}


def operands(image):
    rows = ["role\tva\tfile_offset\tbytes"]

    def raw(addr, length):
        off = image.offset(addr)
        return image.blob[off:off + length]

    def capture(role, addr, expected):
        require(raw(addr, len(expected)) == expected, f"{role} at {addr:#x}")
        rows.append(f"{role}\t{addr:#x}\t{image.offset(addr):#x}\t{expected.hex()}")

    def direct(role, pc, target):
        capture(role, pc, H("e8") + struct.pack("<i", target - pc - 5))
        image.exact_fde(target)

    direct("locus", 0x2FD78DC, 0x332C430)
    capture("last_16_of_header", 0x332C703, H("410f1146f0"))
    require(image.fde(v.LOCUS_EXIT)[0] == 0x332C430, "map exit")
    for i, (arm, call, tail, dest, helper) in ARMS.items():
        off, size, reader = SLOTS[i]
        row = v.LOCUS[i]
        key = row["key"]
        require(key == {3: "ftr", 8: "blp"}[i], "field name")
        table = 0x73DA1C
        capture(key + "_jump", table + 4 * i, struct.pack("<i", arm - table))
        require(image.fde(arm)[0] == 0x332C430 and call == arm + 27, "Locus map arm")
        capture(key + "_arguments", call - 13, H("488dbc24") + struct.pack("<I", off) + H("4c89fe31d2"))
        direct(key + "_read", call, reader)
        # memcpy stores bytes [40, size). The first 40 bytes move separately.
        capture(key + "_tail", tail, H("ba") + struct.pack("<I", size - 40)
                + H("4c8db424") + struct.pack("<I", dest + 40)
                + H("4c89f7488db424") + struct.pack("<I", off + 40)
                + H("ff15") + struct.pack("<i", 0x64DF508 - tail - 30))
        capture(key + "_head", tail + 30, H("48899c24") + struct.pack("<I", dest))
        for layout, (entry, offsets) in LAYOUTS.items():
            pc = int(row[layout]["value_call"][0], 16)
            source = int(row[layout]["source_args"][0][0], 16)
            require(image.fde(pc)[0] == entry and pc == source + 13, "writer source")
            require(v.offset(image, row, layout) == offsets[i], "argument offset")
            capture(key + "_" + layout, source, H("498d97") + struct.pack("<I", offsets[i]))
            direct(key + "_" + layout + "_call", pc, helper)
        pc = int(row["compact"]["key_address"][0], 16)
        literal = pc + 7 + struct.unpack("<i", raw(pc + 3, 4))[0]
        capture(key + "_key_load", pc, H("488d35") + struct.pack("<i", literal - pc - 7) + H("ba03000000"))
        capture(key + "_literal", literal, key.encode())
        direct(key + "_key_call", pc + 15, 0x57CF860)
        print(key, "reader", tuple(map(hex, image.exact_fde(reader))), "writer", tuple(map(hex, image.exact_fde(helper))))
    capture("fs_base", 0x3000C87, H("64488b042500000000"))
    capture("pextrw", 0x326E81F, H("660fc5d101"))
    capture("memcpy_got", 0x37A1A64, H("4c8b2d9ddad302"))
    for pc, code in COMPARE.items():
        capture("cmpneqsd", pc, code)
    return ("\n".join(rows) + "\n").encode()


def machine(image):
    # Reuse the core's seed and 17-byte bounds on initialized FS accesses.
    with patch.object(v, "THREAD_OPS", TLS):
        v.thread_state(image)

    def thread_pointer(m, _):
        # mov rax, qword ptr fs:[0]. Thread storage starts at FS-0x450.
        m.regs[X.RAX] = X.HEAP_BASE + 0xF000
        return 0x3000C90

    v.emulate.base.PC_HOOKS[0x3000C87] = thread_pointer
    def extract(m, _):
        # pextrw edx, xmm1, 1 on the short Reserve.l pair error path.
        m.regs[X.RDX] = m.xmm[1] >> 16 & 0xFFFF
        return 0x326E824

    v.emulate.base.PC_HOOKS[0x326E81F] = extract
    reader = v.maps.Reader(image)
    require(reader.syms[0x64DF508] == "memcpy", "GOT symbol")

    class Reader(reader._machine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # The reserve reader loads memcpy into r13 before calling it.
            libc = v.emulate.base.LIBC
            target = 0x7600002000 + 16 * list(libc).index("memcpy")
            self.memory.statics[0x64DF508] = target
            self.slots[target] = libc["memcpy"]

    reader._machine = Reader
    return reader


class Writer(X.Machine):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for pc, code in COMPARE.items():
            require(self.read_code(pc, 5) == code, "cmpneqsd operand")
            modrm = code[3]
            self.cache[pc] = X.Insn(pc, 5, "cmpneqsd", modrm >> 3 & 7, modrm & 7)

    def step(self, row):
        if row.op == "cmpneqsd":
            # SSE predicate 4, unordered or unequal, leaves the upper lane.
            unequal = X.to_float(self.xmm[row.a]) != X.to_float(self.xmm[row.b])
            self.set_low(row.a, X.MASK[8] if unequal else 0)
            return row.next
        return super().step(row)


def a(*items):
    if len(items) < 16:
        return v.a(items)
    return H("dc") + len(items).to_bytes(2, "big") + b"".join(items)


Y, N = H("c3"), H("c2")
EMPTY, ZERO, ZERO_RATES = H("90"), H("00"), H("9400000000")
NEG_ZERO = H("cb8000000000000000")
MAX, MIN = H("cfffffffffffffffff"), H("d38000000000000000")
EPOCH = s("1970-01-01T00:00:00")
DAY = s("2024-02-29")
RATE = H("9401020304")


def tracker(alt):
    # Arrays exercise the readers independently of the field names and
    # map lengths emitted by the two named writers.
    rates = a(NEG_ZERO, ZERO, H("ca3fc00000"), H("cb7ff8000000000123"))
    vip = a(a(MAX, RATE, H("ca3f800000")), a(ZERO, ZERO_RATES, ZERO))
    mm = H("9292050692ff00")
    targets = [(u(8), H("cb4000000000000000")), (u(1), NEG_ZERO)]
    schedule = a(
        ZERO_RATES if alt else rates,
        H("929090") if alt else a(vip, mm),
        NEG_ZERO,
        H("04"),
        u(5),
        EMPTY if alt else v.pairs(targets),
        H("9190") if alt else H("919292070892090a"),
        N if alt else Y,
    )
    if alt:
        trial = a(ZERO_RATES, a(ZERO, NEG_ZERO, ZERO, ZERO), s("-0001-01-01"))
        fee = a(ZERO_RATES, NEG_ZERO, trial, NEG_ZERO)
        user = a(NIL, fee, EMPTY, NIL, v.pair(ZERO, H("96000000000000")))
        referrer = a(s(""), ZERO, v.pair(u(8), a(EPOCH)), ZERO, ZERO)
        return a(schedule, EMPTY, v.pair(u(1), user), v.pair(u(3), referrer), EMPTY, ZERO, ZERO, ZERO, EMPTY, N)
    trial = a(rates, RATE, DAY)
    fee = a(RATE, H("04"), trial, H("05"))
    tokens = v.pairs([(H("02"), H("96010203040506")), (H("01"), H("96000700080009"))])
    user = a(u(2), fee, v.pair(u(3), MAX), s("+10000-01-02"), tokens)
    users = v.pairs([(u(7), user), (u(4), H("80"))])
    referrer = a(s("CODE"), H("0b"), v.pair(u(7), a(T)), H("0c"), H("0d"))
    refs = v.pairs([(u(6), referrer), (u(5), H("80"))])
    codes = v.pairs([(s("z"), u(5)), (s("CODE"), u(6))])
    return a(schedule, a(u(8), u(1)), users, refs, codes, MAX, MIN, MAX, v.pair(u(4), H("91920203")), Y)


def pool(alt):
    if alt:
        reserve = a(EPOCH, ZERO, ZERO, ZERO, NIL, NIL, H("9294000000009400000001"), ZERO_RATES, H("03"), NIL)
        reserves = a(N, ZERO, v.pair(H("01"), reserve))
        backstop = H("92c090")
        user = a(a(ZERO, EPOCH), v.pair(H("01"), H("92920000920000")))
        users = v.pair(u(4), user)
        limit = H("920001")
        return a(
            N, N, N, N, ZERO, ZERO, N, ZERO, ZERO, reserves, ZERO, NEG_ZERO, backstop,
            limit, limit, limit, a(ZERO, EPOCH), limit, limit, N, ZERO, users,
        )
    legs = H("9294010203049405060708")
    reserve = a(T, H("03"), H("04"), H("05"), H("06"), H("07"), legs, H("94090a0b0c"), H("0d"), ZERO)
    reserves = a(Y, H("02"), v.pair(H("02"), reserve))
    params = v.pairs([(H("09"), H("93030405")), (H("02"), H("93c0c000"))])
    backstop = a(H("ca3fc00000"), params)
    user = a(a(H("03"), T), v.pair(H("02"), H("92920809920a0b")))
    users = v.pairs([(u(4), user), (u(1), a(a(ZERO,T),EMPTY))])
    return a(
        N, Y, N, Y, MAX, H("0a"), Y, H("05"), H("d1ff7f"), reserves,
        H("03"), NEG_ZERO, backstop, H("920102"), H("920304"), H("920506"), a(H("07"), T),
        H("920809"), H("920a0b"), Y, H("0c"), users,
    )


def read(reader, i, data):
    require(len(data) < 0x1000 - 16, "input crosses the synthetic map frame")
    r = v.read(reader, "locus", i, data)
    require((0x2FD78DC, 0x332C430) in r.calls and (ARMS[i][1], SLOTS[i][2]) in r.calls, "field dispatch")
    return r


def replay(reader, i, data):
    key = ("locus", i)
    r = read(reader, i, data)
    require(r.status == "accepted" and not r.left, f"reader {key} {r.status} left={r.left}")
    material = v.locus_material(i, r)
    stored = r.m.memory.bytes_at(r.m.regs[X.RSP] + ARMS[i][3], len(material))
    require(material == stored, "scratch differs from stored value")
    require(r.m.heap.next < X.HEAP_BASE + 0x170000, "overlapping heaps")
    outputs = []
    for layout in LAYOUTS:
        trace = []
        with patch.object(X, "Machine", Writer):
            frame = v.write_frame(reader, {key: stored}, r.m.memory, layout, trace)
        row = next(x for x in trace if (x["scope"], x["index"]) == key)
        require(int(row["target"], 16) == ARMS[i][4], "writer callee")
        require(int(row["call"], 16) == int(v.LOCUS[i][layout]["value_call"][0], 16), "writer PC")
        begin, end = row["begin"], row["end"]
        header = s(v.LOCUS[i]["key"])
        require(begin < end and frame[begin - len(header):begin] == header, "field bounds")
        outputs.append(frame[begin:end])
    require(outputs[0] == outputs[1], "compact and expanded bytes differ")
    return outputs[0]


def fixtures(reader):
    files = {}
    table = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    for name, alt in (("populated", False), ("alternate", True)):
        for i, data in ((3, tracker(alt)), (8, pool(alt))):
            out = replay(reader, i, data)
            require(out != data and replay(reader, i, out) == out, "writer reread")
            refused = H("c3")
            bad = read(reader, i, refused)
            require(bad.status in ("rejected", "returned") and bad.error is not None, "wrong type")
            key = v.LOCUS[i]["key"]
            table.append(f"{name}\tlocus\t{i}\t{key}\t{data.hex()}\t{out.hex()}\t{refused.hex()}")
            files[f"{name}-locus-{i}.rmp"] = out
            print(name, key, len(data), "->", len(out), hashlib.sha256(out).hexdigest(), "wrong type", bad.status)
    files["replay.tsv"] = ("\n".join(table) + "\n").encode()
    return files



def mutations(i):
    # Every substitution is relative to exactly one occurrence in the
    # target's populated value. A same case must be a new canonical value.
    if i == 3:
        yield "short-rates", s("rates") + H("94") + NEG_ZERO, s("rates") + H("93") + NEG_ZERO, "refuse"
        yield "bad-day", DAY, s("2023-02-29"), "refuse"
        yield "duplicate-user", s("0x" + 20 * "04") + H("80"), s("0x" + 20 * "07") + H("80"), "refuse"
        yield "overflow", MIN, H("cf8000000000000000"), "refuse"
        yield "bool", s("trials_disabled") + Y, s("trials_disabled") + H("01"), "refuse"
        yield "duplicate-token", H("920286a156"), H("920186a156"), "refuse"
        yield "missing-schedule", s("fee_schedule"), s("fee_schedulX"), "refuse"
        yield "long-int", s("n_per_bucket") + H("0d"), s("n_per_bucket") + H("cc0d"), "normalize"
        yield "signed-max", MIN, H("cf7fffffffffffffff"), "same"
        return
    for label, old, new in (
        ("duration", "a165cb3ff8000000000000", "a165cbbff8000000000000"),
        ("max-zero", "a14d06", "a14d00"),
        ("min-zero", "a16d07", "a16d00"),
        ("price-zero", "a16f0d", "a16f00"),
        ("backstop-p-zero", "a17003", "a17000"),
        ("backstop-P-zero", "a15004a163", "a15000a163"),
        ("limit-zero", "a4706d646c82a16e03a16d04", "a4706d646c82a16e03a16d00"),
        ("duplicate-param", "920281a16300", "920981a16300"),
        ("overflow", "a3706d61d1ff7f", "a3706d61cf8000000000000000"),
        ("reserve-legs", "a16c9284", "a16c9184"),
        ("user-legs", "92029282a16208", "92029182a16208"),
    ):
        yield label, H(old), H(new), "refuse"
    yield "guard-zero", s("bucket_millis") + H("02"), s("bucket_millis") + ZERO, "refuse"
    yield "long-int", s("mbs") + H("0c"), s("mbs") + H("cc0c"), "normalize"
    yield "reorder", H("a175c3a17002"), H("a17002a175c3"), "normalize"
    for word in ("e0", "d0df", "d080", "d18000", "d2ffff7fff", "d280000000", "d3ffffffff7fffffff", "cc80"):
        yield "amount-" + word, s("pma") + H("d1ff7f"), s("pma") + H(word), "same"


def controls(reader, files):
    table = ["index\tcase\toffset\tbefore\tafter\texpect\tstatus\tleft\tresult_byte"]
    for i in SLOTS:
        base = files[f"populated-locus-{i}.rmp"]
        counts = {"refuse": 0, "normalize": 0, "same": 0}
        for label, old, new, expect in mutations(i):
            require(base.count(old) == 1, label)
            changed = base.replace(old, new)
            result = read(reader, i, changed)
            if expect == "refuse":
                require(result.status in ("rejected", "returned") and result.error is not None, label)
            else:
                # Normalize to the base, or preserve an independently accepted
                # changed value. Check the full child in both writer layouts.
                expected = base if expect == "normalize" else changed
                require(replay(reader, i, changed) == expected, label)
            counts[expect] += 1
            tag = result.error[0] if result.error is not None else "-"
            table.append("\t".join(map(str, (i, label, base.index(old), old.hex(), new.hex(), expect,
                                             result.status, result.left, tag))))
        print("controls", v.LOCUS[i]["key"], counts)
    return ("\n".join(table) + "\n").encode()


def main():
    image = X.load_image(expected=SHA)
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    files = {"operands.tsv": operands(image)}
    with patch.dict(v.LOCUS_SLOTS, SLOTS), patch.dict(v.emulate.base.PC_HOOKS):
        v.trackers._psllq(image)
        reader = machine(image)
        files.update(fixtures(reader))
        files["controls.tsv"] = controls(reader, files)
    for name, data in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    print("Verified", len(files), "files")


if __name__ == "__main__":
    main()
