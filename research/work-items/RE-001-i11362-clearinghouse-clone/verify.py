"""Identify the 0x510-byte rows copied by the node #115 function at 0x5b45e30."""
import hashlib
import struct
import sys
from bisect import bisect_right
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / "RE-012-i11358-state-file-cancels"))
import orders115 as o  # noqa: E402

x = o.live.x
clearing = o.live.named.module("clearing")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CLONE, END, STRIDE = 0x5B45E30, 0x5B4864F, 0x510
STEP, STORE = 0x5B47B18, 0x5B47DB1
FIELDS = {call: offset for _, call, offset in clearing.FIELDS}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def site(im, pc, size):
    off = im.offset(pc)
    return bytes(im.blob[off:off + size])


def edges(im):
    # Existing vector reader, writer and all 19 field instructions.
    clearing.sites(im)
    check(len(FIELDS) == 19 and len(set(FIELDS.values())) == 19, "writer columns")
    check(im.exact_fde(CLONE) == (CLONE, END), "clone extent")
    check(sha(site(im, CLONE, END - CLONE)) ==
          "6ce0fc71abca39620e6a2de6a021d605bef27c890268141ba7063415b7dd67a5", "clone digest")
    check([a for a, b in im.fde_ends.items() if b - a == END - CLONE] == [CLONE], "other equal extent")
    check(im.fde(0x55EA0B3)[0] == 0x55EA030, "exchange parent")
    code = site(im, 0x55EA0A4, 20)
    check(code[:3] == b"\x48\x81\xc6" and code[7:11] == b"\x48\x8d\xbc\x24", "vector arguments")
    check(code[15] == 0xe8 and 0x55EA0B8 + struct.unpack_from("<i", code, 16)[0] == CLONE, "clone edge")
    field = struct.unpack_from("<I", code, 3)[0]
    check(field == clearing.WRITERS["compact"][2] == 0x7C0, "Locus.cls address")
    for pc, opcode in ((0x5B45E45, "4d69f4"), (STEP, "4981c7"), (STORE, "4869db")):
        check(site(im, pc, 7) == bytes.fromhex(opcode) + struct.pack("<I", STRIDE), "row stride")
    check(site(im, 0x5B47044, 8) == bytes.fromhex("450fb6af09050000"), "leverage load")
    call = site(im, 0x5B47276, 5)
    check(call[0] == 0xE8 and 0x5B4727B + struct.unpack_from("<i", call, 1)[0] == 0x52165B0,
          "recent OI tree clone")
    return field


def fixture(name, expected):
    data = (ITEMS / "RE-009-node115-abci-named-checkpoint" / (name + ".rmp")).read_bytes()
    check(sha(data) == expected, name)
    state = o.mp.load(data)
    check(o.mp.dump(state) == data, "input encoding")
    return state


def make():
    full = fixture("populated", "b058c185d84bd9c0a877c9471dbaa21659024cf18dc474440383ea70c0ac4c03")
    other = fixture("alternate", "bcd36f5396f3152371dd426483f4c7f8dea31b35340e91dc8b904d34e93df309")
    locus = full["exchange"]["locus"]
    a, = locus["cls"]
    b, = other["exchange"]["locus"]["cls"]
    # Five members are originally equal. Give each a distinct alternate.
    for key, value in (("adl_shortfall_remaining", 51), ("bridge2_withdraw_fee", 61),
                       ("max_withdraw_leverage", 8), ("last_set_global_time", "2024-01-02T03:04:05.679"),
                       ("lnsgt", "1970-01-02T00:00:00")):
        b.put(key, value)
    keys = [key for key, _ in a]
    check(len(set(keys)) == 19 and keys == [key for key, _ in b], "named members")
    rows = [a, b]
    for key, value in b:
        row = o.mp.Map(a)
        row.put(key, value)
        check([k for k, v in row if v != a[k]] == [key], "single change " + key)
        rows.append(row)
    single = o.mp.dump(full)
    locus.put("cls", [])
    empty = o.mp.dump(full)
    locus.put("cls", rows)
    return keys, empty, single, o.mp.dump(full)


def variants(mixed):
    state = o.mp.load(mixed)
    locus = state["exchange"]["locus"]
    a, b = locus["cls"][:2]
    rows = [b, b]
    for recent, capped in ((0, 0), (64, 11), (65, 12)):
        row = o.mp.load(o.mp.dump(a))
        main = row["moh"]["Main"]
        main.put("asset_to_recent_oi", [[i, i * 11] for i in range(1, recent + 1)])
        main.put("assets_at_open_interest_cap", list(range(1, capped + 1)))
        rows.append(row)
    locus.put("cls", rows + [b])
    return o.mp.dump(state)


def check_shapes(w, base, heap):
    # Row 2 has empty collections. Rows 3 and 4 cross two independent
    # representation boundaries in the first Main map and the cap set.
    for i, entries, map_bytes, set_bytes in ((2, 0, 0, 0), (3, 64, 1024, 104), (4, 65, 288, 200)):
        row = base + STRIDE * i
        check(w.q(row + 0x378) == 1 << 63, "Main variant")
        check(w.q(row + 0x380) == (entries if entries <= 64 else 1 << 63), "recent OI tag")
        check(w.q(row + 0x398) == entries, "recent OI length")
        check(heap.get(w.q(row + 0x388), 0) == map_bytes, "recent OI storage")
        check(heap.get(w.q(row + 0x3D0), 0) == set_bytes, "capped set root")
    boxes, names = [], []
    for i in (0, 1, 5):
        row = base + STRIDE * i
        check(w.q(row + 0x378) != 1 << 63, "Hip3 variant")
        schema = w.q(row + 0x4A0)
        check(heap.get(schema) == 176, "Hip3 schema box")
        boxes.append(schema)
        for off, expected in ((0, b"abc"), (24, b"abc def")):
            data = w.q(schema + off + 8)
            check(w.q(schema + off + 16) == len(expected), "Hip3 string length")
            check(data in heap and w.b(data, len(expected)) == expected, "Hip3 schema text")
            names.append(data)
    check(len(set(boxes + names)) == 9, "shared Hip3 schema storage")
    return boxes, names


class Trace(o.live.Live):
    def step(self, ins):
        self.pc = ins.va
        if ins.va in (0x5B47283, 0x5B4723F, 0x5B4739D, 0x5B4724C, 0x5B47276):
            self.branches.append(ins.va)
        if ins.va == clearing.WRITE:
            self.in_cls = True
        if ins.va == clearing.WRITERS["compact"][1] + 5:
            self.in_cls = False
        if ins.va == STEP:
            self.cursor.append(self.regs[x.R15])
        if ins.va == STORE:
            self.index.append(self.regs[x.RBX])
        if ins.va == clearing.WRITE_ROW:
            self.write_rows.append(self.regs[x.RSI])
        if ins.va in FIELDS:
            self.writes.append((self.regs[x.R15], ins.va))
        return super().step(ins)


class SourceRead(Exception):
    pass


def guarded_reader(read, blocks, hits=None):
    # Watch every nonempty overlapping read, including a copy beginning
    # before the protected allocation. Intervals must be disjoint.
    addresses = sorted(p for p in blocks if blocks[p])
    check(all(p + blocks[p] <= q for p, q in zip(addresses, addresses[1:])), "block overlap")

    def watch(at, count):
        if count:
            i = bisect_right(addresses, at + count - 1) - 1
            while i >= 0 and addresses[i] + blocks[addresses[i]] > at:
                if hits is None:
                    raise SourceRead(hex(at))
                hits.add(addresses[i])
                i -= 1
        return read(at, count)
    return watch


def replay(image, raw, count, field, keys, change=False):
    loaded = o.live.Loaded(image, raw)
    w = Trace(image, loaded, {0x5B47048: 8} if change else None)
    w.cursor, w.index, w.write_rows, w.writes = [], [], [], []
    w.branches = []
    src, out = w.S + field, w.zero(24)
    ptr = w.q(src + 8)
    check(w.q(src + 16) == count, "row count")
    old = dict(w.live)
    before = {p: sha(w.b(p, size)) for p, size in old.items()}
    touched = set()
    reads = [set() for _ in range(count)]
    read = w.memory.bytes_at
    observe = guarded_reader(read, old, touched)

    def trace(at, size):
        if ptr <= at < ptr + count * STRIDE and size:
            index, offset = divmod(at - ptr, STRIDE)
            check(offset + size <= STRIDE, "cross-row read")
            reads[index].add((offset, size, w.pc))
        return observe(at, size)

    with patch.object(w.memory, "bytes_at", trace):
        w.call(CLONE, (out, src))
    check(w.cursor == [ptr + STRIDE * i for i in range(count)], "source cursors")
    check(w.index == list(range(count)), "output indices")
    check(all(w.live.get(p) == n and sha(w.b(p, n)) == before[p] for p, n in old.items()), "source modified")
    dst = w.q(out + 8)
    check(w.q(out) == w.q(out + 16) == count, "result header")
    new = {p: n for p, n in w.live.items() if p not in old}
    if count:
        check(ptr in touched and dst in new and new[dst] == count * STRIDE, "independent rows")
    else:
        check(dst == 8 and not new and not touched, "empty vector")


    def write(base, avoid, allocations):
        # Other fields in the enclosing file still live on the original heap.
        w.write_rows.clear()
        w.writes.clear()
        w.in_cls = False
        seen = set()
        guarded = guarded_reader(guarded_reader(read, avoid), allocations, seen)

        def track(at, size):
            return (guarded if w.in_cls else read)(at, size)

        with patch.object(w.memory, "bytes_at", track):
            actual = w.file()
        expected_rows = [base + i * STRIDE for i in range(count)]
        check(not w.in_cls and w.write_rows == expected_rows, "writer row addresses")
        check(w.writes == [(p, pc) for p in expected_rows for pc in FIELDS], "writer field visits")
        return actual, seen

    original = w.b(src, 24)
    w.memory.put_bytes(src, w.b(out, 24))
    actual, seen = write(dst, old, new)
    missing = set(new) - seen
    blocks = {0: 0, 1: 42, 6: 172, 21: 808}[count]
    check(len(touched) == len(new) == blocks, "allocation count")
    check(all(new[p] == 52 for p in missing), "unread block size")
    check(len(missing) == {0: 0, 1: 3, 6: 15, 21: 61}[count], "writer allocation coverage")
    visits = len(w.writes)

    # Some allocations are not needed for serialization. Clone again
    # with reads of all allocations of the original checkpoint rejected.
    out2 = w.zero(24)
    consumed = set()
    w.cursor.clear()
    w.index.clear()
    with patch.object(w.memory, "bytes_at", guarded_reader(guarded_reader(read, old), new, consumed)):
        w.call(CLONE, (out2, out))
    check(consumed == set(new), "second clone did not reach every allocation")
    check(w.cursor == [dst + i * STRIDE for i in range(count)], "second source cursors")
    check(w.index == list(range(count)), "second output indices")
    fresh = {p: n for p, n in w.live.items() if p not in old and p not in new}
    check(sorted(new.values()) == sorted(fresh.values()), "allocation sizes")
    w.memory.put_bytes(src, w.b(out2, 24))
    again, visited = write(w.q(out2 + 8), old | new, fresh)
    check(again == actual and len(visited) == len(seen), "second detached write")

    if count == 6:
        # Compare both branch decisions per generation, including the tree helper call.
        main = [0x5B4723F, 0x5B4739D]
        path = [0x5B47283] * 2 + main * 2 + [0x5B4723F, 0x5B4724C, 0x5B47276, 0x5B47283]
        check(w.branches == path * 2, "variant and map branches")
        last = w.q(out2 + 8)
        check_shapes(w, ptr, old)
        boxes, names = check_shapes(w, dst, new)
        check_shapes(w, last, fresh)

        # Same name, different owner. Substitution is byte-invisible.
        w.memory.put_bytes(src, w.b(out, 24))
        w.words(boxes[0] + 8, names[2])
        check(write(dst, old, new)[0] == raw, "alias should serialize identically")
        try:
            check_shapes(w, dst, new)
        except ValueError as err:
            check(str(err) == "shared Hip3 schema storage", "wrong alias failure")
        else:
            raise ValueError("sibling alias missed")
        w.words(boxes[0] + 8, names[0])
        w.memory.put_bytes(names[0], b"xyz")
        expected = o.mp.load(raw)
        expected["exchange"]["locus"]["cls"][0]["moh"]["Hip3"]["schema"].put("name", "xyz")
        check(write(dst, old, new)[0] == o.mp.dump(expected), "sibling name changed")
        w.memory.put_bytes(src, w.b(out2, 24))
        check(write(last, old | new, fresh)[0] == raw, "second copy changed")
        check_shapes(w, ptr, old)
        print("Main 0/64/65 and cap sets 0/11/12, Hip3 sibling alias rejected, one name changed")

    if count:
        # Challenge the guard at the root and separately one pointer
        # deeper, after both complete writes have succeeded.
        if change:
            w.memory.put_bytes(src, original)
        else:
            # The first Hip3 row has an empty universe. Challenge its
            # schema box instead of the Main row's universe buffer.
            offset = 0x4A0 if count == 6 else 8
            alias = w.q(ptr + offset)
            check(alias in old and w.q(dst + offset) in new, "nested alias input")
            w.memory.put_bytes(src, w.b(out, 24))
            w.words(dst + offset, alias)
        try:
            write(ptr if change else dst, old, {})
        except SourceRead as exc:
            address = int(str(exc), 16)
            expected = ptr if change else alias
            check(expected <= address < expected + old[expected], "wrong blocked allocation")
        else:
            raise ValueError("source guard inactive")

    if change:
        state = o.mp.load(raw)
        row, = state["exchange"]["locus"]["cls"]
        check(row["max_withdraw_leverage"] == 7 and row["perform_auto_deleveraging"] is True, "control input")
        row.put("max_withdraw_leverage", 1)
        check(actual != raw and actual == o.mp.dump(state), "leverage control")
    else:
        check(actual == raw, "whole-file mismatch")
    print("leverage control" if change else "unchanged", "rows", count, "source blocks", len(touched),
          "new blocks", len(new), "blocks read by writer", len(seen), "field visits", visits, sha(actual))
    if not count or change:
        return []
    offsets = sorted(FIELDS.values()) + [STRIDE]
    lines = []
    for key, (call, start) in zip(keys, FIELDS.items(), strict=True):
        end = offsets[offsets.index(start) + 1]
        # These are observed reads within each member span, not a claim
        # that padding or spare capacity participates in the clone.
        for accesses in reads:
            check(any(at < end and at + size > start for at, size, _ in accesses), "no read of " + key)
        witness = min((at, size, pc) for at, size, pc in reads[0] if at < end and at + size > start)
        at, size, pc = witness
        lines.append(f"{key}\t{start:#x}\t{call:#x}\t{at:#x}\t{size}\t{pc:#x}")
    return lines


def report():
    image = x.load_image(expected=SHA)
    field = edges(image)
    keys, empty, single, mixed = make()
    replay(image, empty, 0, field, keys)
    replay(image, single, 1, field, keys, True)
    replay(image, variants(mixed), 6, field, keys)
    lines = replay(image, mixed, 21, field, keys)
    check(len(lines) == 19, "read spans")
    return ("member\toffset\twriter_call\tsample_read\tbytes\treading_pc\n" + "\n".join(lines) + "\n").encode()

if __name__ == "__main__":
    files = ["README.md", "fields.tsv", "offline.log", "owners.tsv", "verify.py"]
    manifest = "".join(f"{sha((HERE / f).read_bytes())}  {f}\n" for f in files)
    check((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "evidence manifest")
    table = (HERE / "owners.tsv").read_text().splitlines()
    check(len(table) == 2 and table[1].split("\t")[:8] ==
          [hex(CLONE), hex(END), str(END - CLONE), "Clearinghouse", "risk", "R2b", "probable", "6ce0fc71abca"],
          "owner proposal")
    check((HERE / "fields.tsv").read_bytes() == report(), "member record")
    print("19 named fields, two clone generations, original and nested aliases rejected")
