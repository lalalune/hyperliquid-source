"""#3923 / #115 Locus.cls. Interpret the reader and both named writers offline."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


samples = module("cls_samples", HERE / "samples.py")
v = module("typed", HERE.parent / "RE-009-node115-abci-typed-checkpoint" / "verify.py")
X, require, H = v.X, v.require, bytes.fromhex
KEY = "locus", 1
READ = 0x2F4D3E0
VECTOR = 0x3899FE0
ROW = 0x3274E70
WRITE = 0x52F8530
WRITE_ROW = 0x5AEC940
WRITERS = {
    "compact": (0x5480950, 0x5480B17, 0x7C0),
    "expanded": (0x5481900, 0x5481AC7, 0x1330),
}
THREAD = (
    (0x470E6F4, 0x470E700, 0x470E705),
    (0x4705664, 0x4705670, 0x4705675),
    (0x47015A3, 0x47015AE, 0x47015B2),
    (0x4704641, 0x470464D, 0x4704651, 0x470465A),
    (0x47068F4, 0x4706900, 0x4706905),
    (0x3000C93,),
)
# Each entry gives a load or address calculation against the row in R15,
# the value call reached from it, and the corresponding row displacement.
# user_states is inlined. Its first child is the table at row +0x60.
FIELDS = (
    (0x5AEC9E2, 0x5AEC9E8, 0),
    (0x5AECA8C, 0x5AECA98, 0x60),
    (0x5AECC13, 0x5AECC22, 0x148),
    (0x5AECC57, 0x5AECC66, 0x4A8),
    (0x5AECC9F, 0x5AECCAE, 0x4B0),
    (0x5AECCC2, 0x5AECCDD, 0x508),
    (0x5AECCED, 0x5AECD08, 0x4B8),
    (0x5AECD18, 0x5AECD33, 0x4C0),
    (0x5AECD43, 0x5AECD52, 0x2F8),
    (0x5AECD62, 0x5AECD71, 0x4C8),
    (0x5AECD81, 0x5AECD9C, 0x318),
    (0x5AECDAC, 0x5AECDBC, 0x509),
    (0x5AECDCC, 0x5AECDE7, 0x4F0),
    (0x5AECDF7, 0x5AECE12, 0x4FC),
    (0x5AECE22, 0x5AECE33, 0x4E0),
    (0x5AECE43, 0x5AECE5E, 0x338),
    (0x5AECE6E, 0x5AECE89, 0x358),
    (0x5AECE99, 0x5AECEA8, 0x378),
    (0x5AECEB8, 0x5AECED3, 0x4E8),
)


def take(image, va, n):
    i = image.offset(va)
    return image.blob[i:i + n]


def sites(image):
    rows = ["meaning\tva\tfile_offset\tbytes\tdecoded_operand"]

    def capture(label, va, size, info):
        data = take(image, va, size)
        rows.append(f"{label}\t{va:#x}\t{image.offset(va):#x}\t{data.hex()}\t{info}")
        return data

    def edge(label, parent, pc, target):
        require(image.fde(pc)[0] == parent, label + " parent")
        image.exact_fde(target)
        raw = capture(label, pc, 5, hex(target))
        require(raw[0] == 0xe8 and pc + 5 + struct.unpack("<i", raw[1:])[0] == target, label + " call")

    read_at = lambda pc, n: take(image, pc, n)
    require(X.SHA256 == TARGET, "release")
    require(v.LOCUS[1]["key"] == "cls", "catalogue key")
    require(image.fde(v.LOCUS_EXIT)[0] == 0x332C430, "visitor stop")
    edge("Exchange to Locus", 0x2FD7260, 0x2FD78DC, 0x332C430)
    edge("cls arm", 0x332C430, 0x332D134, READ)
    edge("vector read", READ, 0x2F4D668, VECTOR)
    edge("row read", VECTOR, 0x389A09E, ROW)
    require(capture("type name", 0x7D23BF, 14, "Clearinghouses") == b"Clearinghouses", "type")
    capture("reader arguments", 0x332D10F, 0x25, "rsp+0xc70")
    capture("success and stored copy", 0x332D139, 0x41, "tag 9, rsp+0xc78 to +0x1d8")
    capture("row allocation", 0x389A014, 7, "0x510")
    capture("cached memcpy", 0x389A04C, 7, "0x64df508")
    capture("row store", 0x389A060, 0x1c, "0x510")
    require(take(image, 0x3000C87, 9) == H("64488b042500000000"), "thread pointer load")
    capture("thread pointer", 0x3000C87, 9, "FS:0")
    for pcs in THREAD:
        for pc in pcs:
            end = X.decode(read_at, pc + 1).next
            capture("initialized thread state", pc, end - pc, "FS")
    for layout, (entry, pc, offset) in WRITERS.items():
        f = v.LOCUS[1][layout]
        require(int(f["value_call"][0], 16) == pc and v.offset(image, v.LOCUS[1], layout) == offset, layout)
        edge(layout, entry, pc, WRITE)
        addr, raw = f["source_args"][0]
        require(capture(layout + " source", int(addr, 16), len(raw) // 2, hex(offset)) == H(raw), layout)
    capture("writer stride", 0x52F8578, 7, "0x510")
    edge("row write", WRITE, 0x52F8659, WRITE_ROW)
    capture("row map count", 0x5AEC96D, 5, "0x13")
    edge("scale binary64", 0x5B6B930, 0x5B6B995, 0x4E380C0)
    require(capture("scale second item", 0x5B6B9A8, 2, "edx=0") == H("31d2"), "token zero")
    edge("scale integer", 0x5B6B930, 0x5B6B9AA, 0x57D00B0)
    for name, (source, pc, offset) in zip(samples.NAMES, FIELDS, strict=True):
        fetch = X.decode(read_at, source)
        if offset:
            require(fetch.b[0] == "m" and fetch.b[1] == X.R15 and fetch.b[4] == offset, name)
        else:
            require(fetch.b == ("r", X.R15), name)
        capture(name, source, fetch.next - source, f"row+{offset:#x}")
        edge(name, WRITE_ROW, pc, X.decode(read_at, pc).target)
    return ("\n".join(rows) + "\n").encode()


def make_reader(image):
    v.trackers._psllq(image)
    v.THREAD_OPS = THREAD
    v.thread_state(image)
    # The default sequenced-map constructor loads the thread pointer itself.
    # Preserve the following add and initialized-byte test at 0x3000c90/93.
    require(take(image, 0x3000C87, 9) == H("64488b042500000000"), "FS:0")

    def thread_pointer(m, _):
        m.regs[X.RAX] = X.HEAP_BASE + 0xF000
        return 0x3000C90

    v.emulate.base.PC_HOOKS[0x3000C87] = thread_pointer
    v.LOCUS_SLOTS[1] = (0x1D8, 24, READ)
    # Let the outer Exchange arm inspect the returned error itself. Locus
    # does not use tag 9 as its outer success discriminant.
    v.emulate.READERS[0] = 0x332C430
    reader = v.maps.Reader(image)
    slot = 0x64DF508
    require(reader.syms[slot] == "memcpy", "memcpy import")

    class ReaderMachine(reader._machine):
        def __init__(m, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # 0x389a04c loads the import before the first indirect call.
            libc = v.emulate.base.LIBC
            address = 0x7600002000 + 16 * list(libc).index("memcpy")
            m.memory.statics[slot] = address
            m.slots[address] = libc["memcpy"]

    reader._machine = ReaderMachine
    return reader


def visit(reader, raw, label, ok):
    # The one-entry harness puts its map accessor at input +0x1000.
    require(len(raw) + 16 <= 0x1000, "input overlaps accessor")
    r = v.read(reader, *KEY, raw)
    require((0x2FD78DC, 0x332C430) in r.calls and (0x332D134, READ) in r.calls, label + " path")
    if not ok:
        require(r.status == "returned" and r.result_tag == 2 and r.error is not None,
                f"{label}: expected Err, got {r.status}")
        return r
    require(r.status == "accepted" and r.left == 0, f"{label}: {r.status}, {r.left} left")
    base = r.m.regs[X.RSP]
    material = v.locus_material(1, r)
    require(r.m.memory.read(base + 0xC70, 1) == 9, label + " success")
    require(material == r.m.memory.bytes_at(base + 0xC78, 24), label + " vector copy")
    cap, ptr, count = struct.unpack("<QQQ", material)
    require(cap >= count and (not count or r.m.heap.size[ptr] >= count * 0x510), label + " storage")
    require((0x2F4D668, VECTOR) in r.calls and r.calls.count((0x389A09E, ROW)) == count, label + " rows")
    return r


def emit(reader, r, label, layout):
    trace = []
    material = v.locus_material(1, r)
    _, address, size = struct.unpack("<QQQ", material)
    visits, calls = [], []
    parent = X.Machine

    class Observer(parent):
        def step(m, instruction):
            if instruction.va == WRITE_ROW:
                visits.append(m.regs[X.RSI])
            if instruction.va in field_calls:
                calls.append(instruction.va)
            return super().step(instruction)

    field_calls = [pc for _, pc, _ in FIELDS]
    X.Machine = Observer
    try:
        frame = v.write_frame(reader, {KEY: material}, r.m.memory, layout, trace)
    finally:
        X.Machine = parent
    require(visits == [address + 0x510 * i for i in range(size)], label + " row pointers")
    require(calls == field_calls * size, label + " row fields")
    entry = next(x for x in trace if (x["scope"], x["index"]) == KEY)
    require(entry["target"] == hex(WRITE) and entry["call"] == hex(WRITERS[layout][1]), label)
    return frame[entry["begin"]:entry["end"]]


def replay(reader, label, raw, again=False):
    r = visit(reader, raw, label, True)
    compact = emit(reader, r, label, "compact")
    expanded = emit(reader, r, label, "expanded")
    require(compact == expanded and compact, label + " writer mismatch")
    second = visit(reader, compact, label + " named", True)
    if again:
        for layout in WRITERS:
            require(emit(reader, second, label, layout) == compact, label + " re-encode")
    return compact


def generate(reader):
    files = {"operands.tsv": sites(reader.im)}
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    values = {}
    for label, cases, bad in (("populated", [samples.populated()], H("c0")),
                              ("alternate", [samples.alternate()], H("9180"))):
        raw = samples.pack(cases)
        encoded = replay(reader, label, raw, True)
        require(encoded != raw, label)
        visit(reader, bad, label, False)
        files[f"locus-{label}-1.rmp"] = values[label] = encoded
        rows.append(f"{label}\tlocus\t1\tcls\t{raw.hex()}\t{encoded.hex()}\t{bad.hex()}")
        print(label, len(raw), "->", len(encoded), "bytes", hashlib.sha256(encoded).hexdigest())
    files["replay.tsv"] = ("\n".join(rows) + "\n").encode()
    rows = ["case\tinput\tencoded"]
    for label, cases in samples.others():
        raw = samples.pack(cases)
        encoded = replay(reader, label, raw)
        rows.append(f"{label}\t{raw.hex()}\t{encoded.hex()}")
        print(label, len(raw), "->", len(encoded), "bytes")
    files["additional.tsv"] = ("\n".join(rows) + "\n").encode()
    files["controls.tsv"] = controls(reader, values)
    return files


def controls(reader, values):
    rows = ["case\tfixture\tstart\tbefore\tafter\tresult\tleft\terror_tag"]
    counts = {"refuse": 0, "rewrite": 0, "accept": 0}
    for label, fixture, before, after, expected in samples.mutations():
        raw = values[fixture]
        require(raw.count(before) == 1, label + " occurrence")
        start = raw.index(before)
        amended = raw[:start] + after + raw[start + len(before):]
        tag, left = "-", 0
        if expected == "refuse":
            r = visit(reader, amended, label, False)
            tag, left = r.error[0], r.left
        else:
            emitted = replay(reader, label, amended)
            require(emitted == (raw if expected == "rewrite" else amended), label + " output")
        rows.append("\t".join(map(str, [label, fixture, start, before.hex(), after.hex() or "-",
                                         expected, left, tag])))
        counts[expected] += 1
    print("Named mutations", counts)
    return ("\n".join(rows) + "\n").encode()


def main():
    im = X.load_image()
    print("Linux x86-64 node #115", X.SHA256)
    files = generate(make_reader(im))
    for name, data in files.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(data == path.read_bytes(), name + " differs")
    print("Locus.cls verified against the compact and expanded named writers")


if __name__ == "__main__":
    main()
