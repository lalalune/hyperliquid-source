"""Static Linux #115 MessagePack replay of Locus[2] through both named writers."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load("typed", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py")
values = load("spot_values", HERE / "values.py")
X, H, s, require = v.X, v.H, v.s, v.require
KEY = ("locus", 2)
LAYOUTS = {"compact": 0x5480B5B, "expanded": 0x5481B0B}
READ, WRITE = 0x31B5450, 0x5AEFEB0
COPY, SIZE = 0x2810, 0x5F0
# Reader call in the named arm, writer call, byte offset within SpotClearinghouse.
# The first five writer calls follow separate calls for the key. From the
# sixth member onward the helper itself emits the key.
FIELDS = [
    ("meta", 0x31B5DD9, 0x5AEFF52, 0x10),
    ("user_states", 0x31B62DE, 0x5AEFF8F, 0x370),
    ("daily_exchange_scaled_and_raw_vlms", 0x31B6185, 0x5AF00F1, 0x4D0),
    ("token_to_genesis", 0x31B61F7, 0x5AF0133, 0x4F0),
    ("token_to_max_supply", 0x31B6028, 0x5AF0174, 0x510),
    ("token_fees_collected", 0x31B6379, 0x5AF0190, 0x530),
    ("native_token", 0x31B6479, 0x5AF01AC, 0),
    ("spot_dusting_opted_out_users", 0x31B6266, 0x5AF01C8, 0x5C8),
    ("evm_transfer_escrows", 0x31B653A, 0x5AF01E4, 0x550),
    ("eec", 0x31B6108, 0x5AF0200, 0x5B0),
    ("eebl", 0x31B64CC, 0x5AF021C, 0x5E0),
    ("token_to_pending_evm_contract", 0x31B5F8A, 0x5AF0234, 0x570),
    ("pmr", 0x31B609D, 0x5AF024C, 0x590),
    ("soh", 0x31B63EA, 0x5AF0267, 0x3B8),
]
MAP_CALLS = {0x4DA95BB: 0x52B0AA0, 0x4DA9D8C: 0x52ECE40}

# FS operations in the sequenced-map paths, using the same initialized,
# synthetic per-thread words as the shared interpreter.
THREAD_OPS = (
    (0x4703185, 0x4703192, 0x4703197, 0x47031A1),
    (0x46FE065, 0x46FE070, 0x46FE074),
    (0x3000C93,),
    (0x46FB082, 0x46FB08E, 0x46FB093),
    (0x46FA544, 0x46FA550, 0x46FA555),
    (0x46FDB54, 0x46FDB60, 0x46FDB65),
    (0x46FCC45, 0x46FCC52, 0x46FCC57, 0x46FCC61),
    (0x46F94C4, 0x46F94CF, 0x46F94D3, 0x46F94DD),
    (0x47052B5, 0x47052C2, 0x47052C7, 0x47052D1),
    (0x470F782, 0x470F78E, 0x470F792, 0x470F79C),
)


def at(image, va, n):
    pos = image.offset(va)
    return image.blob[pos : pos + n]


def direct(image, pc):
    data = at(image, pc, 5)
    require(data[0] == 0xE8, f"call at {pc:#x}")
    target = pc + 5 + struct.unpack("<i", data[1:])[0]
    image.exact_fde(target)
    return target


def tsv(rows):
    return "".join("\t".join(map(str, row)) + "\n" for row in rows).encode()


def operands(image):
    rows = [("meaning", "fde_start", "fde_end", "va", "file_offset", "bytes", "target")]

    def take(label, pc, n, data=None, callee=None):
        begin, end = image.fde(pc)
        raw = at(image, pc, n)
        require(pc + n <= end and (data is None or H(data) == raw), label)
        if callee is not None:
            require(direct(image, pc) == callee, label + " target")
        rows.append((label, hex(begin), hex(end), hex(pc), hex(image.offset(pc)), raw.hex(),
                     hex(callee) if callee else "-"))

    take("Locus reader scratch", 0x332CD8B, 8, "488dbc24700c0000")
    take("Locus reader call", 0x332CD98, 5, callee=READ)
    take("copy tail length", 0x332CDF2, 5, "bac8050000")
    take("copy tail source", 0x332CDFF, 8, "488db424980c0000")
    take("copy head destination", 0x332CE24, 8, "4c89a42410280000")
    take("copy tail destination", 0x332CE44, 8, "488dbc2438280000")
    take("copy tail length again", 0x332CE6E, 5, "bac8050000")
    for layout, pc in LAYOUTS.items():
        require(v.offset(image, v.LOCUS[2], layout) == 0x80, layout + " offset")
        take(layout + " Locus source", pc - 13, 7, "498db780000000")
        take(layout + " scl call", pc, 5, callee=WRITE)
    take("named member count", 0x5AEFEDC, 5, "ba0e000000")
    for name, rd, wr, _ in FIELDS:
        require(image.fde(rd)[0] == READ and image.fde(wr)[0] == WRITE, name + " FDE")
        take(name + " reader", rd, 5, callee=direct(image, rd))
        take(name + " writer", wr, 5, callee=direct(image, wr))
    take("daily map base", 0x5AEFFBF, 7, "498b86d0040000")
    take("native token tag and payload", 0x5AF019F, 7, "498b16498b4e08")
    take("genesis stride 3 * 32", 0x4DA9555, 8, "488d347f48c1e605")
    take("supply stride 16", 0x4DA9D32, 4, "48c1e704")
    for pc, target in MAP_CALLS.items():
        take("map iterator", pc, 5, callee=target)
    take("FS self pointer", 0x3000C87, 9, "64488b042500000000")
    take("TokenInfo copy slot", 0x38B133C, 7, "4c8b25c5e1c202")
    take("TokenInfo copy", 0x38B13C8, 3, "41ffd4")
    take("TokenInfo reader stride", 0x38B1304, 7, "4969df58010000")
    take("TokenInfo reader", 0x38B138E, 5, callee=0x3176CE0)
    take("frozen_users reader", 0x3177568, 5, callee=0x451B4E0)
    take("frozen_users offset", 0x5A28F2B, 4, "498d5610")
    take("frozen_users writer", 0x5A28F35, 5, callee=0x5AB08E0)
    take("frozen_users key", 0x5AB090C, 5, callee=0x57CF860)
    take("frozen_users tag", 0x5AB0920, 3, "833a01")
    take("frozen_users payload", 0x5AB0925, 4, "4883c208")
    take("frozen_users set", 0x5AB0937, 5, "e9949881ff")
    take("frozen_users nil", 0x5AB0962, 4, "c60430c0")
    return tsv(rows)


def make_reader(image):
    v.LOCUS_SLOTS[2] = (COPY, SIZE, READ)
    v.trackers._psllq(image)
    v.THREAD_OPS += THREAD_OPS
    v.thread_state(image)

    def fs_base(m, _row):
        m.regs[X.RAX] = X.HEAP_BASE + 0xF000
        return 0x3000C90

    v.emulate.base.PC_HOOKS[0x3000C87] = fs_base
    reader = v.maps.Reader(image)
    require(reader.syms[0x64DF508] == "memcpy", "TokenInfo copy import")
    libc = v.emulate.base.LIBC

    class InitCopy(reader._machine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # TokenInfo caches memcpy in r12 before the first indirect call.
            target = 0x7600002000 + 16 * list(libc).index("memcpy")
            self.memory.statics[0x64DF508] = target
            self.slots[target] = libc["memcpy"]

    reader._machine = InitCopy
    return reader


def read(reader, data, rejected=False):
    # The existing single-entry harness places the input at heap +0x2000 and
    # its access object at +0x3000. Never let constructed input overlap it.
    require(len(data) + len(s("locus")) + 1 + len(s("scl")) <= 0x1000, "input too long")
    r = v.read(reader, *KEY, data)
    require((0x332CD98, READ) in r.calls, "scl arm not reached")
    if rejected:
        require(r.status in ("rejected", "returned") and r.error is not None, "expected rejection: " + r.status)
        return r
    require(r.status == "accepted" and not r.left, f"{r.status}, left {r.left}")
    require(r.m.heap.next < X.HEAP_BASE + 0x170000, "heap outside copied range")
    require(v.locus_material(2, r) == r.m.memory.bytes_at(r.m.regs[X.RSP] + 0xC70, SIZE), "arm copy")
    return r


def emit(reader, r, layout):
    """Observe child calls and vector lengths without changing their results."""
    material = v.locus_material(2, r)
    trace, calls = [], {}
    original = X.Machine.step

    def watch(m, row):
        if row.op == "call" and (WRITE <= row.va < 0x5AF02B3 or row.va in MAP_CALLS):
            calls[row.va] = (row.target, m.memory.read(v.VEC + 16, 8), m.regs[X.RSI], m.regs[X.RDX])
        return original(m, row)

    X.Machine.step = watch
    try:
        frame = v.write_frame(reader, {KEY: material}, r.m.memory, layout, trace)
    finally:
        X.Machine.step = original
    item = next(a for a in trace if (a["scope"], a["index"]) == KEY)
    start, end = item["begin"], item["end"]
    require((int(item["call"], 16), int(item["target"], 16)) == (LAYOUTS[layout], WRITE), layout)
    require(frame[start - 4 : start] == s("scl") and frame[start] == 0x8E, "named header")
    for pc, target in MAP_CALLS.items():
        require(calls[pc][0] == target, "map helper not entered")
    boundaries = []
    for index, (key, rd, wr, offset) in enumerate(FIELDS):
        target, pos, si, dx = calls[wr]
        require(direct(reader.im, wr) == target, key + " call")
        if index not in (2, 6):  # inlined iterator and two scalar words
            require((si if index in (0, 3, 4) else dx) == v.BASE + 0x80 + offset, key + " argument")
        at_key = pos - len(s(key)) if index < 5 else pos
        require(start < at_key < end and frame[at_key : at_key + len(s(key))] == s(key), key + " name")
        boundaries.append((key, hex(offset), hex(rd), hex(wr), at_key - start, at_key + len(s(key)) - start))
    return frame[start:end], boundaries


def both(reader, r):
    compact = emit(reader, r, "compact")
    require(compact == emit(reader, r, "expanded"), "writer bytes or boundaries disagree")
    return compact


def replay(reader, raw):
    encoded, spans = both(reader, read(reader, raw))
    require(encoded != raw, "test must exercise a changed representation")
    result = read(reader, encoded)
    for key, pc, _, _ in FIELDS:
        require((pc, direct(reader.im, pc)) in result.calls, key + " named read")
    material = v.locus_material(2, result)
    rows, count = struct.unpack_from("<QQ", material, 0x30)
    require(result.calls.count((0x3177568, 0x451B4E0)) == count, "frozen_users reader count")
    require(encoded.count(s("frozen_users")) == count, "frozen_users writer count")
    offset = 0
    for index in range(count):
        offset = encoded.index(s("frozen_users"), offset) + len(s("frozen_users"))
        tag = result.m.memory.read(rows + index * 0x158 + 0x10, 4)
        require((tag, encoded[offset]) in ((0, 0xC0), (1, 0x90), (1, 0x91)), "frozen_users tag")
    require(both(reader, result) == (encoded, spans), "second write changed the named value")
    return encoded, spans


def controls(reader, outputs):
    """Mutate the named writer bytes. Normalizations must return to the original."""
    rows = [("name", "fixture", "offset", "remove", "insert", "outcome", "reader", "left")]
    p, a, b = "populated", "alternate", "ordering"

    def check(name, base, old, new, normalize=False):
        encoded = outputs[base]
        require(encoded.count(old) == 1 and old != new, name + " ambiguous change")
        pos = encoded.index(old)
        data = encoded[:pos] + new + encoded[pos + len(old):]
        try:
            r = read(reader, data, rejected=not normalize)
            if normalize:
                require(both(reader, r)[0] == encoded, name + " failed to normalize")
        except X.EvidenceError as e:
            raise X.EvidenceError(f"{name}: {e}") from e
        rows.append((name, base, pos, old.hex(), new.hex(), "normalize" if normalize else "reject", r.status, r.left))

    def member(name, base, key, old, new, normalize=False):
        check(name, base, s(key) + H(old), s(key) + H(new), normalize)

    member("bool-for-frozen-users", "mixed", "frozen_users", "c0", "c3")
    # The named map path supplies None if the member is absent. Both
    # writers put the key back with an explicit nil.
    data = outputs["mixed"]
    first = data.index(s("token_infos") + H("928c")) + len(s("token_infos")) + 1
    users = data.index(s("frozen_users") + H("c0"), first)
    check("missing-frozen-users", "mixed", data[first:users + len(s("frozen_users")) + 1],
          H("8b") + data[first + 1:users], True)
    check("short-token-id", p, s("0x000102030405060708090a0b0c0d0e0f"), s("0x00"))
    check("invalid-day", p, s("daily_exchange_scaled_and_raw_vlms") + H("9192") + s(values.DAY),
          s("daily_exchange_scaled_and_raw_vlms") + H("9192") + s("2024-02-30"))
    check("date-before-min", b, s("-262143-01-01"), s("-262144-12-31"))
    check("date-after-max", b, s("+262142-12-31"), s("+262143-01-01"))
    check("wrong-case", p, s("Enabled"), s("enabled"))
    check("bad-role", p, s("QuestionOutcome"), s("QuestionOutcomE"))
    check("bad-hint", p, s("uDecimal"), s("udecimal"))
    check("bad-action", p, s("settleOutcome"), s("settleOutcomE"))
    member("zero-px", p, "token_to_approx_usdc_pxs", "91920301", "91920300")
    member("decimals-overflow", p, "szDecimals", "04", "cd0100")
    member("wei-decimals-overflow", p, "weiDecimals", "07", "cd0100")
    member("contract-too-large", p, "evm_extra_wei_decimals", "7f", "cc80")
    member("contract-too-small", p, "evm_extra_wei_decimals", "d080", "d1ff7f")
    member("zero-limit", p, "eebl", "82a16e02a16d04", "82a16e02a16d00")
    member("missing-limit", p, "eebl", "82a16e02a16d04", "81a16e02")
    member("negative-wei", p, "token_fees_collected", "9192090b", "919209ff")
    member("one-side", p, "tokens", "920102", "9101")
    member("three-sides", p, "tokens", "920102", "93010203")
    member("duplicate-order-key", p, "tto", "92920403920201", "92920403920401")
    member("duplicate-sorted-key", p, "token_fees_collected", "9192090b", "9292090b92090c")
    check("missing-meta", a, H("8e") + s("meta"), H("8e") + s("metA"))
    check("extra-outer-member", a, H("8e") + s("meta"), H("8f") + s("unused") + H("01") + s("meta"), True)
    check("wide-header", p, H("8e") + s("meta"), H("de000e") + s("meta"), True)
    check("short-day", b, s("2024-02-01"), s("2024-2-1"), True)
    member("wide-native", p, "native_token", "0c", "cc0c", True)
    member("zero-escrow-counter", a, "eec", "80", "81a16e00", True)
    member("zero-limit-count", b, "eebl", "81a16d01", "82a16e00a16d01", True)
    member("duplicate-set", p, "liquid_base_tokens", "93020304", "9402030402", True)
    member("reorder-set", p, "liquid_base_tokens", "93020304", "93040203", True)
    member("reorder-map", p, "token_to_max_supply", "929201cfffffffffffffffff920209",
           "929202099201cfffffffffffffffff", True)
    return rows


def derive(reader):
    outputs, files = {}, {}
    table = [("fixture", "scope", "index", "key", "input", "encoded", "refused")]
    calls = [("fixture", "key", "offset", "read_call", "write_call", "key_start", "value_start", "value_end")]
    extra = {"ordering": "order-and-bounds.rmp", "mixed": "mixed-options.rmp", "large": "large-maps.rmp"}
    for name, build in [
        ("populated", values.populated), ("alternate", values.alternate), ("ordering", values.ordering),
        ("mixed", values.mixed), ("large", values.large),
    ]:
        raw = values.pack(v, build(v))
        encoded, spans = replay(reader, raw)
        outputs[name] = encoded
        for i, span in enumerate(spans):
            end = spans[i + 1][-2] if i + 1 < len(spans) else len(encoded)
            require(span[-1] < end, "missing field bytes")
            calls.append((name, *span, end))
        if name in extra:
            files[extra[name]] = encoded
        else:
            refused = H("c3" if name == "populated" else "01")
            read(reader, refused, rejected=True)
            files[f"locus-{name}-2.rmp"] = encoded
            table.append((name, *KEY, "scl", raw.hex(), encoded.hex(), refused.hex()))
        print(name, len(raw), "->", len(encoded), "sha256", hashlib.sha256(encoded).hexdigest(), flush=True)
    checks = controls(reader, outputs)
    print("14 named members checked in each of 5 values, two writer layouts, two passes")
    print("two wrong-type controls plus", sum(row[5] == "reject" for row in checks),
          "rejected mutations and", sum(row[5] == "normalize" for row in checks), "normalizations")
    files.update({"replay.tsv": tsv(table), "calls.tsv": tsv(calls), "controls.tsv": tsv(checks)})
    return files


def main():
    image = X.load_image()
    require(X.SHA256 == DIGEST and hashlib.sha256(image.blob).hexdigest() == DIGEST, "target")
    print(HERE.name, "Linux x86-64 node #115", DIGEST, flush=True)
    v.check_fields(image)
    files = {"operands.tsv": operands(image)}
    files.update(derive(make_reader(image)))
    for name, data in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, name + " differs")
    print("Verified", len(files), "offline outputs.")


if __name__ == "__main__":
    main()
