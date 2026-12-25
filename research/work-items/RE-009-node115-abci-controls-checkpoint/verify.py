"""RE-009, #3923. Interpret the two counter children of named Locus on #115."""
import argparse
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py"
spec = importlib.util.spec_from_file_location("typed_checkpoint", CORE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H, a, d, s, u, require = v.H, v.a, v.d, v.s, v.u, v.require
# key, nested arm call, result size, reader, named field writer, compact and expanded offsets
FIELDS = {
    10: ("ctr", 0x332D25D, 0x100, 0x32A1740, 0x5679120, 0xA78, 0x15E8),
    11: ("uac", 0x332CAAF, 0x48, 0x3292600, 0x5678C70, 0x9B0, 0x1520),
}
LAYOUTS = ("compact", "expanded")
FS_OPS = ((0x4707C22, 0x4707C2E, 0x4707C33), (0x47027F3, 0x47027FB, 0x4702801))
MEMCPY = 0x64DF508
EMPTY, ZERO, MAX = H("80"), H("00"), H("cfffffffffffffffff")
EPOCH = s("1970-01-01T00:00:00")
NEAR = s("1970-01-01T00:00:00.000000001")
LEAP = s("1999-12-31T23:59:60.123456789")


def tsv(rows):
    return "".join("\t".join(map(str, row)) + "\n" for row in rows).encode()


def setup(image):
    v.check_fields(image)
    v.trackers._psllq(image)
    v.THREAD_OPS += FS_OPS
    v.thread_state(image)
    for i, (_, _, size, helper, *_) in FIELDS.items():
        v.LOCUS_SLOTS[i] = (0xC70, size, helper)
    reader = v.maps.Reader(image)
    # 0x314b433 loads memcpy before call r13 at 0x314b43f. Bind the
    # existing model to its ELF import even when no earlier call used it.
    require(reader.syms[MEMCPY] == "memcpy", "uac memcpy import")
    libc = v.emulate.base.LIBC
    target = 0x7600002000 + 16 * list(libc).index("memcpy")

    class BoundCopy(reader._machine):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.memory.statics[MEMCPY] = target
            self.slots[target] = libc["memcpy"]

    reader._machine = BoundCopy
    return reader


def evidence(im):
    rows = [["observation", "va", "file_offset", "fde_start", "fde_end", "bytes"]]

    def take(name, pc, length, code=True):
        off = im.offset(pc)
        raw = im.blob[off:off + length]
        start = end = ""
        if code:
            lo, hi = im.fde(pc)
            require(pc + length <= hi, name)
            start, end = hex(lo), hex(hi)
        rows.append([name, hex(pc), hex(off), start, end, raw.hex()])
        return raw

    def call(name, pc, dst):
        buf = take(f"{name} -> {dst:#x}", pc, 5)
        require(buf[0] == 0xE8 and pc + 5 + struct.unpack("<i", buf[1:])[0] == dst, name)
        im.exact_fde(dst)

    for i, (key, arm, _, helper, writer, *offsets) in FIELDS.items():
        require(v.LOCUS[i]["key"] == key and im.fde(arm)[0] == 0x332C430, key)
        require(take(key + " scratch", arm - 13, 13) == H("488dbc24700c00004c89fe31d2"), key)
        call(key + " reader", arm, helper)
        for layout, offset in zip(LAYOUTS, offsets):
            record = v.LOCUS[i]
            require(v.offset(im, record, layout) == offset, layout)
            item = record[layout]
            src = int(item["source_args"][0][0], 16)
            take(f"{layout} {key} +{offset:#x}", src, 7)
            call(layout + " " + key, int(item["value_call"][0], 16), writer)
        info = v.LOCUS[i]["compact"]
        for field in ("key_address", "key_length"):
            addr, raw = info[field]
            require(take(key + " " + field, int(addr, 16), len(H(raw))) == H(raw), field)
    require(take("Locus names", 0x929388, 6, False) == b"ctruac", "names")
    require(take("ctr member names", 0x929567, 16, False) == b"tnvntcsctosoacad", "ctr keys")
    take("ctr tail copy", 0x332D2EC, 27)
    take("uac final frame stores", 0x332CB0E, 80)
    take("uac pair memcpy import", 0x314B433, 15)
    take("uac array FS", 0x4707C22, 21)
    take("uac bin FS", 0x47027F3, 19)
    take("uac read row stride", 0x4707C59, 7)
    take("uac write row stride", 0x52D4D5E, 7)
    take("uac user +0xd0", 0x52D4DD2, 7)
    branch = take("uac named write branch", 0x5678CB4, 6)
    require(branch[:2] == H("0f84") and 0x5678CBA + struct.unpack("<i", branch[2:])[0] == 0x52D4C90,
            "uac sequence writer")
    im.exact_fde(0x52D4C90)
    take("ac first bucket epoch check", 0x4D95937, 33)
    take("ac second bucket epoch check", 0x4D9596E, 41)
    take("ctr.ac default date vector", 0x456700, 16, False)
    for name, pc, dst in [
        ("ctr.ac read", 0x32A21B6, 0x333EEF0),
        ("uac collection read", 0x32927E9, 0x4707BF0),
        ("uac pair read", 0x4707D06, 0x314AED0),
        ("uac user read", 0x314B105, 0x32E36C0),
        ("uac value read", 0x314B3D0, 0x333EEF0),
        ("uac insertion", 0x4707D9D, 0x47154F0),
        ("ac liquidation read", 0x333F632, 0x3118E40),
        ("ac bucket read", 0x333F714, 0x30DB2F0),
        ("ctr.ac omission", 0x5679429, 0x4E44E10),
        ("ctr.ac write", 0x5679462, 0x4D95850),
        ("uac user write", 0x52D4E7A, 0x531FE80),
        ("uac value write", 0x52D4F24, 0x4D95850),
        ("ac.M write", 0x4D95B6C, 0x4E0BB40),
        ("ac.b write", 0x4D95BA3, 0x4E0BB40),
        ("ac.c write", 0x4D95BDD, 0x4E0BB40),
        ("ac.s write", 0x4D95C33, 0x5184A30),
        ("ac.t write", 0x4D95C6B, 0x4E0DBF0),
        ("bucket timestamp", 0x5184B52, 0x5307510),
    ]:
        call(name, pc, dst)
    return tsv(rows)


def named(**fields):
    return d([(s(key), val) for key, val in fields.items()])


def nested(path, val):
    for key in reversed(path.split(".")):
        val = named(**{key: val})
    return val


def fixtures():
    def seq(first, n):
        return [bytes([first + j]) for j in range(n)]

    # Positional records with distinct values at every leaf. Next use sparse
    # records in a different order, including explicit defaults and wide tags.
    ac = a(seq(1, 4) + [a(seq(j, 5)) for j in (5, 10, 15)] + [a([H("14"), v.T]), a([H("15"), LEAP])])
    sparse = named(t=named(t=NEAR), s=named(n=ZERO, t=EPOCH), c=named(l=MAX), L=H("cc7f"))
    yield "populated", 10, a(seq(22, 6) + [ac, H("1c")]), H("c3")
    yield "populated", 11, v.pairs([(u(0xAB), ac), (u(1), EMPTY), (u(8), sparse)]), H("c3")
    yield "alternate", 10, named(ad=H("cd0080"), ac=sparse, tn=ZERO), named(ac=named(M=H("01")))
    yield "alternate", 11, v.pair(u(1), sparse), v.pairs([(u(1), EMPTY), (u(1), sparse)])


def boundaries():
    # Probe each leaf in isolation. A wrong parent omission predicate would
    # otherwise be obscured by the other populated fields in its record.
    ac = list("pmlL") + [f"{r}.{k}" for r in "Mbc" for k in "tscul"]
    ac += ["s.n", "s.t", "t.n", "t.t"]
    for i in FIELDS:
        leaves = ["tn", "vn", "tc", "sc", "to", "so", "ad"] + ["ac." + k for k in ac] if i == 10 else ac
        for path in leaves:
            clock = path in ("ac.s.t", "ac.t.t", "s.t", "t.t")
            for accept, val in ((True, NEAR if clock else MAX), (False, s("2025-02-29T00:00:00") if clock else H("ff"))):
                row = nested(path, val)
                yield i, "only-" + path if accept else "bad-" + path, accept, row if i == 10 else v.pair(u(3), row)
        for bad in ("c0", "c3", "00"):
            yield i, "wrong-" + bad, False, H(bad)

    for name, val in [
        ("empty", EMPTY), ("empty-positional", H("90")), ("unknown", named(extra=H("01"))),
        ("zero", named(tn=ZERO, ad=ZERO)), ("ac-empty", named(ac=EMPTY)),
        ("ac-epoch", named(ac=named(s=named(t=EPOCH), t=named(n=ZERO, t=EPOCH)))),
        ("ac-date", nested("ac.s.t", s("1970-01-02T00:00:00"))),
        ("ac-second", nested("ac.t.t", s("1970-01-01T00:00:01"))),
        ("ac-timestamp", nested("ac.t.t", s("+10000-02-29T03:04:05.123456"))),
        ("unordered", named(ad=H("01"), tn=H("02"))),
        ("case", named(ac=named(M=named(t=H("03")), m=H("04"), L=H("02"), l=H("01")))),
        ("widths", a([H(x) for x in ("7f", "cc80", "ccff", "cd0100", "cdffff", "ce00010000")] +
                     [named(p=H("ceffffffff"), m=H("cf0000000100000000")), MAX])),
        ("wide-tag", named(tn=H("cf0000000000000001"))),
    ]:
        yield 10, name, True, val
    for name, val in [
        ("duplicate", d([(s("tn"), H("01"))] * 2)),
        ("nested-duplicate", named(ac=d([(s("m"), H("01"))] * 2))),
        ("truncated", H("81a2746e")), ("too-many", H("99010203040506800708")),
        ("float", named(tn=H("ca3f800000"))), ("nil-counter", named(sc=v.NIL)),
        ("negative-nanos", nested("ac.t.t", s("2001-01-01T00:00:00.-1"))),
    ]:
        yield 10, name, False, val
    for name, val in [
        ("empty", H("90")), ("empty-bin", H("c400")),
        ("upper-user", v.pair(s("0x" + "AB" * 20), EMPTY)),
        ("zero-rows", v.pairs([(u(2), H("90")), (u(1), named(m=ZERO))])),
        ("array16", H("dc0010") + b"".join(a([u(i), EMPTY]) for i in range(15, -1, -1))),
    ]:
        yield 11, name, True, val
    for name, val in [
        ("map", EMPTY), ("nonempty-bin", H("c40101")), ("bad-bin", v.pair(H("c403010203"), EMPTY)),
        ("bad-text", v.pair(s("abc"), EMPTY)), ("short-pair", a([a([u(1)])])),
        ("long-pair", a([a([u(1), EMPTY, EMPTY])])), ("truncated", v.pair(u(1), EMPTY)[:-1]),
        ("duplicate", v.pairs([(u(1), EMPTY)] * 2)),
        ("duplicate-reencoded", v.pairs([(u(0xAB), EMPTY), (s("0x" + "ab" * 20), EMPTY)])),
        ("row-wrong", v.pair(u(1), H("01"))),
    ]:
        yield 11, name, False, val


def stored(i, result):
    """Reassemble the reader's stores independently of its reused scratch area."""
    def stack(offset, n):
        return result.m.memory.bytes_at(result.m.regs[v.X.RSP] + offset, n)

    if i == 11:
        return stack(0x4D8, 72)
    parts = [(0x5F0, 8), (0x58, 4), (0x1FC, 4), (0x170, 1), (0x1F0, 1),
             (0x190, 6), (0x5F8, 8), (0x1820, 16), (0x4220, 0xD0)]
    return b"".join(stack(*p) for p in parts)


def projection(i, result, material):
    """Compare all counter words and ordered users, excluding padding and metadata."""
    def words(buf):
        return buf[:20] + buf[24:44] + buf[48:]

    require(stored(i, result) == material, f"field {i} scratch to visitor")
    if i == 10:
        return words(material)
    mem = result.m.memory
    base, n = struct.unpack_from("<QQ", material, 8)
    require(n <= 16 and result.calls.count((0x314B3D0, 0x333EEF0)) == n, "uac pair reads")
    rows = [mem.bytes_at(base + j * 0xE8, 0xE8) for j in range(n)]
    return b"".join(row[0xD0:0xE4] + words(row[:0xC8]) for row in rows)


def replay(reader, i, name, expect, raw):
    key = "locus", i
    label = f"{i} {name}"
    record = FIELDS[i]

    def read(data):
        r = v.read(reader, *key, data)
        require((record[1], record[3]) in r.calls, label + " arm")
        return r

    result = read(raw)
    if not expect:
        require(result.status == "rejected" and result.error[0] == 2, label + " " + result.status)
        return result.left, result.error[1][8], b"", b""
    require(result.status == "accepted" and not result.left, label + " " + result.status)
    material = v.locus_material(i, result)
    before = projection(i, result, material)
    value = None
    for layout in LAYOUTS:
        trace = []
        frame = v.write_frame(reader, {key: material}, result.m.memory, layout, trace)
        row = next(x for x in trace if (x["scope"], x["index"]) == key)
        require(int(row["target"], 16) == record[4], label + " writer")
        prefix = s(record[0])
        require(frame[row["begin"] - len(prefix):row["begin"]] == prefix, label + " spelling")
        data = frame[row["begin"]:row["end"]]
        require(data and (value is None or data == value), label + " writers disagree")
        value = data
    again = read(value)
    require(again.status == "accepted" and not again.left, label + " re-read")
    require(projection(i, again, v.locus_material(i, again)) == before, label + " changed words")
    if name.startswith("only-"):
        require(value != EMPTY and (i == 10 or not value.endswith(EMPTY)), label + " omission")
    return result.left, "", value, before


def paired(reader, files):
    """Exercise both arms in one map, including overwrite of the shared scratch."""
    def read(entries):
        saved = v.emulate.base.LOOP_EXIT
        try:
            v.emulate.base.LOOP_EXIT = v.LOCUS_EXIT
            return reader.run("locus", d(entries))
        finally:
            v.emulate.base.LOOP_EXIT = saved

    rows = [["fixture", "input", "order", "outcome", "remaining", "keyed_pair_sha256"]]
    for name in ("populated", "alternate"):
        original = {i: raw for n, i, raw, _ in fixtures() if n == name}
        emitted = {i: files[f"{name}-locus-{i}.rmp"] for i in FIELDS}
        target = b"".join(s(FIELDS[i][0]) + emitted[i] for i in FIELDS)
        for source, values in (("original", original), ("named", emitted)):
            for order in ((10, 11), (11, 10), (10, 10), (11, 11)):
                r = read([(s(FIELDS[i][0]), values[i]) for i in order])
                label = ",".join(map(str, order))
                if order[0] == order[1]:
                    require(r.status == "rejected" and r.error[0] == 2 and r.left == len(values[order[1]]),
                            "duplicate Locus field")
                    rows.append([name, source, label, r.status, r.left, "-"])
                    continue
                require(r.status == "accepted" and not r.left, label)
                material = {("locus", i): stored(i, r) for i in FIELDS}
                for layout in LAYOUTS:
                    trace = []
                    buf = v.write_frame(reader, material, r.m.memory, layout, trace)
                    ctr, uac = [x for x in trace if (x["scope"], x["index"]) in material]
                    pair = buf[ctr["begin"] - len(s("ctr")):uac["end"]]
                    require(pair == target, label + " paired values")
                rows.append([name, source, label, r.status, r.left, hashlib.sha256(target).hexdigest()])
    return tsv(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = v.X.load_image(expected=DIGEST)
    reader = setup(image)
    print(HERE.name, "Linux x86-64 #115", DIGEST)
    files = {"operands.tsv": evidence(image)}
    rows = [["fixture", "scope", "index", "key", "input", "encoded", "refused"]]
    material = [["fixture", "index", "live_words_hex"]]
    for name, i, raw, bad in fixtures():
        _, _, value, words = replay(reader, i, name, True, raw)
        replay(reader, i, name + "-refused", False, bad)
        require(raw != value, "fixture must exercise rewriting")
        rows.append([name, "locus", i, FIELDS[i][0], raw.hex(), value.hex(), bad.hex()])
        material.append([name, i, words.hex()])
        path = f"{name}-locus-{i}.rmp"
        files[path] = value
        print(path, "bytes", len(value), "sha256", hashlib.sha256(value).hexdigest())
    files["replay.tsv"], files["material.tsv"] = tsv(rows), tsv(material)
    files["paired.tsv"] = paired(reader, files)
    print("Two-child Locus maps: 8 accepted in both orders, 8 duplicate keys rejected")
    controls = [["index", "case", "status", "remaining", "error_byte", "input", "encoded"]]
    counts = Counter()
    for i, name, expected, raw in boundaries():
        left, error, value, _ = replay(reader, i, name, expected, raw)
        status = "rejected" if not expected else "canonical" if raw == value else "rewritten"
        counts[i, status] += 1
        controls.append([i, name, status, left, error, raw.hex(), value.hex() or "-"])
    files["boundaries.tsv"] = tsv(controls)
    for name, data in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name + " differs")
    for i in FIELDS:
        print(FIELDS[i][0], "boundaries", {k: counts[i, k] for k in ("canonical", "rewritten", "rejected")})
    print("4 fixture rewrites and 4 refused inputs plus", sum(counts.values()), "boundaries")
    print("Each accepted value agreed across both named writers and retained all live words on re-read.")


if __name__ == "__main__":
    main()
