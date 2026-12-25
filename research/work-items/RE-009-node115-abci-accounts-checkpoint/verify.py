"""Interpret the #115 Locus map arms for ust and vlt and replay their named writers."""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "checkpoint", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
X, require, H, u, a, s, d, pair, pairs = v.X, v.require, v.H, v.u, v.a, v.s, v.d, v.pair, v.pairs
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Locus map arm CALL, success payload in scratch, stored value, size, reader, writer.
FIELDS = {
    4: (0x332CB7E, 0xC70, 0x220, 72, 0x30AFE30, 0x52B2230),
    12: (0x332CC54, 0xC78, 0x1B8, 32, 0x31B4C30, 0x5673E00),
}
OFFSETS = {4: (0x968, 0x14D8), 12: (0xA18, 0x1588)}
LAYOUTS = ("compact", "expanded")
MEMCPY = 0x64DF508


def reader_for(image):
    v.check_fields(image)
    v.trackers._psllq(image)
    v.THREAD_OPS += ((0x470414F, 0x470415B, 0x4704160), (0x470A6E2, 0x470A6EE, 0x470A6F4))
    v.thread_state(image)
    # Let the Exchange arm see the whole Locus result on errors. On success
    # stop at the end of the single nested map entry before required checks.
    v.emulate.READERS[0] = 0x332C430
    for index, (_, _, dest, n, callee, _) in FIELDS.items():
        v.LOCUS_SLOTS[index] = (dest, n, callee)
    reader = v.maps.Reader(image)
    # 0x378bfb7 loads memcpy into r12. The base harness resolves a memory
    # operand on an indirect call but cannot infer an import from call r12.
    require(reader.syms[MEMCPY] == "memcpy", "GOT symbol")

    class Machine(reader._machine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            libc = v.emulate.base.LIBC
            target = 0x7600002000 + 16 * list(libc).index("memcpy")
            self.memory.statics[MEMCPY] = target
            self.slots[target] = libc["memcpy"]

    reader._machine = Machine
    return reader


def operands(image):
    lines = ["purpose\tva\tfile_offset\tbytes"]

    def take(name, va, n):
        offset = image.offset(va)
        raw = image.blob[offset : offset + n]
        lines.append(f"{name}\t{va:#x}\t{offset:#x}\t{raw.hex()}")
        return raw

    def call(name, pc, dest):
        code = take(name, pc, 5)
        require(code[0] == 0xE8 and pc + 5 + struct.unpack("<i", code[1:])[0] == dest, name)
        image.exact_fde(dest)

    for i, (pc, scratch, stored, size, callee, writer) in FIELDS.items():
        require(image.fde(pc)[0] == 0x332C430, "Locus reader")
        call(f"{i} reader", pc, callee)
        take(f"{i} payload +{scratch:#x} to +{stored:#x} ({size} bytes)", pc + 5,
             (0x332CC2D if i == 4 else 0x332CCEB) - pc - 5)
        for layout, expected in zip(LAYOUTS, OFFSETS[i]):
            record = v.LOCUS[i][layout]
            load = record["source_args"][0]
            require(v.offset(image, v.LOCUS[i], layout) == expected, "source offset")
            take(f"{layout} {i} source +{expected:#x}", int(load[0], 16), len(H(load[1])))
            call(f"{layout} {i} writer", int(record["value_call"][0], 16), writer)

    for pc, dst, desc in (
        (0x30B0019, 0x4704120, "ust sequence"), (0x331DBC7, 0x33A2A10, "ust row"),
        (0x52B24B6, 0x54A8880, "ust row writer"),
        (0x54A8A53, 0x4E386D0, "C"), (0x54A8A9C, 0x4E386D0, "P"),
        (0x54A8C29, 0x5675CD0, "a"), (0x54A8C51, 0x5676FE0, "s"),
        (0x31B4E13, 0x378BF20, "vlt sequence"), (0x31B4D65, 0x375FFD0, "vlt map"),
        (0x5673F16, 0x52D78B0, "vlt collector"), (0x52D7C6A, 0x4D7EE30, "vlt row writer"),
        (0x33AD8A2, 0x3112830, "vlt sequence row"), (0x3760107, 0x3112830, "vlt map row"),
    ):
        call(desc, pc, dst)
    take("ust TLS", 0x470414F, 21)
    take("ust bin TLS", 0x470A6E2, 23)
    take("ust stride", 0x52B235D, 4)
    take("ust count including epoch compare", 0x54A8899, 0x54A8931 - 0x54A8899)
    take("ust keys ln R C P t no f", 0x92954D, 9)
    take("ust key r", 0x928F85, 1)
    take("vlt memcpy import", 0x378BFB7, 7)
    take("vlt register call", 0x378C068, 3)
    return ("\n".join(lines) + "\n").encode()


EPOCH = s("1970-01-01T00:00:00")
F, T = H("c2"), H("c3")
MAX = H("cfffffffffffffffff")
MIN_SIGNED = H("d38000000000000000")


def row(**fields):
    return d([(s(k), val) for k, val in fields.items()])


def follower(fraction, basis, amount):
    return a([a([fraction, basis]), amount, EPOCH, v.T])


def vault(relation="normal", *, followers=H("90"), duration=H("00"), policy=F, status=s("D")):
    if relation is None:
        return a([s("missing"), s(""), v.T, u(1), u(2), followers, H("00"), policy, duration, T])
    relationship = row(type=s(relation))
    if relation == "parent":
        relationship = row(type=s(relation), data=row(childAddresses=a([u(9), u(3), u(9)])))
    return a([
        s("Vault " + relation), s("Δ"), v.T, u(0x33), u(0x44), followers,
        H("ca3e000000"), policy, duration, F, relationship, T, status,
    ])


def examples():
    # Signed limits, every non-default member, aliases and explicit defaults.
    full = a([MAX, H("cc80"), MIN_SIGNED, H("cf7fffffffffffffff"), v.T, H("ccff"),
              T, H("cf0000000100000000"), s("disabled"), s("v")])
    partial = row(s=s("s"), a=s("portfolioMargin"), P=H("e0"), C=H("d0df"),
                  t=s("1999-12-31T23:59:60.123456789"))
    defaults = a([H("00")] * 4 + [EPOCH, H("00"), F, H("00"), s("dexAbstraction"), v.NIL])
    yield "populated", 4, pairs([(u(0xF0), full), (u(12), partial), (u(0x72), defaults)]), T
    yield "alternate", 4, pairs([
        (u(3), row(t=s("1970-01-01T00:00:00.000000001"), a=H("02"))),
        (u(1), row(a=d([(s("unifiedAccount"), v.NIL)]), no=MAX, f=T)),
    ]), v.NIL
    followers = d([
        (u(0xDE), follower(H("cb7ff8000000000081"), H("cd0100"), MIN_SIGNED)),
        (u(0x1B), follower(H("ca3f000000"), H("01"), H("d0df"))),
    ])
    parent = vault("parent", followers=followers, duration=H("ca40b80000"), policy=T, status=s("U"))
    yield "populated", 12, d([(u(0xDA), parent), (u(4), vault("child"))]), T
    normal = row(name=s(""), description=s("default policy"), create_time=EPOCH,
                 pool_user=u(7), leader=u(8), user_states=H("80"), leader_commission=H("00"),
                 is_closed=F, lockup_duration=H("cb8000000000000000"), relationship=row(type=s("normal")))
    yield "alternate", 12, pair(u(0xAB), normal), v.NIL


def boundaries():
    for i, value in [(4, H("80")), (12, vault())]:
        yield i, "empty-bin", True, H("c400")
        yield i, "duplicate-then-nil", False, pairs([(u(1), value), (u(1), value), (u(2), v.NIL)])
    yield 4, "empty", True, H("90")
    yield 4, "forced-default", True, pair(u(1), row(s=v.NIL, a=s("default"), C=H("00")))
    # Place both sides of each integer marker threshold in a single array16.
    ints = [-2**63, -2**31 - 1, -2**31, -32769, -32768, -129, -128, -33, -32,
            -1, 0, 1, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63 - 1]
    body = b"".join(a([u(k), row(C=H("d3") + struct.pack(">q", number))])
                    for k, number in enumerate(ints))
    yield 4, "signed-widths", True, H("dc") + struct.pack(">H", len(ints)) + body
    yield 4, "one-field", True, pairs([
        (u(i), row(**{key: value})) for i, (key, value) in enumerate([
            ("ln", MAX), ("R", MAX), ("C", H("ff")), ("P", H("01")),
            ("t", v.T), ("no", MAX), ("f", T), ("r", MAX),
            ("a", s("z")), ("s", s("s")),
        ])
    ])
    yield 4, "map-instead-of-pairs", False, H("80")
    yield 4, "duplicate-user", False, pairs([(u(3), H("80")), (u(3), H("80"))])
    yield 4, "duplicate-member", False, pair(u(1), d([(s("r"), H("00")), (s("r"), H("01"))]))
    for key, val in (("C", MAX), ("ln", H("ff")), ("a", H("05")), ("s", H("02")), ("f", H("01"))):
        yield 4, "invalid-" + key, False, pair(u(1), row(**{key: val}))
    yield 12, "empty", True, H("80")
    yield 12, "subnormal", True, pair(u(1), vault(duration=H("cb0000000000000001")))
    yield 12, "duplicate-user", False, pairs([(u(1), vault()), (u(1), vault())])
    f = follower(H("00"), H("00"), H("ff"))
    yield 12, "duplicate-follower", False, pair(u(1), vault(followers=pairs([(u(2), f), (u(2), f)])))
    yield 12, "invalid-status", False, pair(u(1), vault(status=s("d")))
    yield 12, "invalid-policy", False, pair(u(1), vault(policy=H("01")))
    yield 12, "missing-relationship", False, pair(u(1), vault(None))
    yield 12, "invalid-relationship", False, pair(u(1), vault("unknown"))
    for key, duration in (("negative", "ff"), ("infinite", "cb7ff0000000000000"), ("nan", "cb7ff8000000000001")):
        yield 12, key + "-lockup", False, pair(u(1), vault(duration=H(duration)))


def read(reader, i, raw, ok):
    require(len(raw) + 12 < 4096, "single-map input exceeds harness buffer")
    r = v.read(reader, "locus", i, raw)
    pc, scratch, _, n, callee, _ = FIELDS[i]
    require((0x2FD78DC, 0x332C430) in r.calls and (pc, callee) in r.calls, "reader dispatch")
    if not ok:
        require(r.status == "returned" and r.result_tag == 2 and r.error is not None, f"refusal {r.status}")
        return r
    require(r.status == "accepted" and r.left == 0, f"read {i}: {r.status}, {r.left} bytes left")
    source = r.m.memory.bytes_at(r.m.regs[X.RSP] + scratch, n)
    require(v.locus_material(i, r) == source, f"stored {i} header")
    return r


def emit(reader, i, result):
    key = ("locus", i)
    raw = v.locus_material(i, result)
    values = []
    for layout in LAYOUTS:
        trace = []
        frame = v.write_frame(reader, {key: raw}, result.m.memory, layout, trace)
        record = next(r for r in trace if (r["scope"], r["index"]) == key)
        expected = v.LOCUS[i][layout]["value_call"][0]
        require(record["call"] == expected and record["target"] == hex(FIELDS[i][-1]), "writer dispatch")
        start, end = record["begin"], record["end"]
        require(frame[:start].endswith(s(v.LOCUS[i]["key"])) and start < end, "writer key and extent")
        values.append(frame[start:end])
    require(values[0] == values[1], f"two writers differ for {i}")
    return values[0]


def replay(reader, i, raw):
    encoded = emit(reader, i, read(reader, i, raw, True))
    again = emit(reader, i, read(reader, i, encoded, True))
    require(again == encoded, f"second writer pass for {i}")
    return encoded


def together(reader, files):
    # Keep the writer inputs in one reader heap. Both map orders must leave
    # the same logical values live in the two distinct stored slots.
    lines = ["fixture\torder\toutcome\tremaining\tust_extent\tvlt_extent"]
    for name in ("populated", "alternate"):
        inputs = {i: raw for fixture, i, raw, _ in examples() if fixture == name}
        for first, second in ((4, 12), (12, 4), (4, 4), (12, 12)):
            order = [first, second]
            raw = d([(s(v.LOCUS[i]["key"]), inputs[i]) for i in order])
            saved = v.emulate.base.LOOP_EXIT
            try:
                v.emulate.base.LOOP_EXIT = v.LOCUS_EXIT
                r = reader.run("locus", raw)
            finally:
                v.emulate.base.LOOP_EXIT = saved
            calls = [pc for pc, _ in r.calls if pc in (FIELDS[4][0], FIELDS[12][0])]
            label = f"{name}\t{first},{second}"
            if first == second:
                require(r.status == "returned" and r.result_tag == 2 and r.error[0] == 6,
                        "duplicate Locus field")
                require(calls == [FIELDS[first][0]] and r.left == len(inputs[second]),
                        "repeated value was read")
                lines.append(f"{label}\tduplicate\t{r.left}\t-\t-")
                continue
            require(r.status == "accepted" and r.left == 0, "two-entry reader")
            require(calls == [FIELDS[i][0] for i in order], "two-entry dispatch")
            material = {("locus", i): v.locus_material(i, r) for i in order}
            extents = {}
            for layout in LAYOUTS:
                trace = []
                frame = v.write_frame(reader, material, r.m.memory, layout, trace)
                for entry in trace:
                    i = entry["index"]
                    if (entry["scope"], i) in material:
                        start, end = entry["begin"], entry["end"]
                        require(frame[start:end] == files[f"{name}-locus-{i}.rmp"], "joint field")
                        require(extents.setdefault(i, (start, end)) == (start, end), "joint offset")
            require(extents[4][1] < extents[12][0], "joint writer order")
            lines.append(f"{label}\taccepted\t0\t" + "\t".join(f"{lo}..{hi}" for lo, hi in
                                                          (extents[4], extents[12])))
    print("4 two-field reads in both key orders and 4 duplicate-field refusals")
    return ("\n".join(lines) + "\n").encode()


def main():
    image = X.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == SHA == X.SHA256, "target")
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    reader = reader_for(image)
    files = {"operands.tsv": operands(image)}
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    for name, i, raw, bad in examples():
        value = replay(reader, i, raw)
        require(value != raw, "noncanonical control")
        read(reader, i, bad, False)
        path = f"{name}-locus-{i}.rmp"
        files[path] = value
        rows.append("\t".join([name, "locus", str(i), v.LOCUS[i]["key"], raw.hex(), value.hex(), bad.hex()]))
        print(path, len(value), "bytes", hashlib.sha256(value).hexdigest())
    files["replay.tsv"] = ("\n".join(rows) + "\n").encode()
    files["together.tsv"] = together(reader, files)
    rows = ["index\tcase\taccepted\tleft\terror_tag\tinput\tencoded"]
    passed = failed = 0
    for i, name, ok, raw in boundaries():
        if ok:
            encoded = replay(reader, i, raw).hex()
            passed += 1
            left, tag = 0, "-"
        else:
            r = read(reader, i, raw, False)
            left, tag = r.left, r.error[0]
            if name == "duplicate-then-nil":
                if i == 4:
                    require(left == 24 and r.text == "duplicate key", "immediate duplicate")
                else:
                    require(left == 0 and r.record["template"] == 0x44F07A, "later invalid type")
            encoded = "-"
            failed += 1
        rows.append("\t".join(map(str, [i, name, int(ok), left, tag, raw.hex(), encoded])))
    files["boundaries.tsv"] = ("\n".join(rows) + "\n").encode()
    for name, raw in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, name + " mismatch")
    print(f"4 normalized fixtures, 4 wrong-type refusals, {passed} positive and {failed} negative boundaries")
    print("Both named writers agree on each value before and after re-reading. No byte masks.")


if __name__ == "__main__":
    main()
