"""Static checks of both phases of the #115 consensus message filter."""
from hashlib import sha256
import csv
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("output_filter_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

START = 0x2317b10
SIZE = 670
STRIDE = 376
MODE = 0x1560a40
TAGS = (
    (0x9e, 0x5a, 0x40, 0x40, 0x40, 0xba, 0xc0, 0x47, 0x5a),
    (0x184, 0xfe, 0x172, 0x172, 0x172, 0x17b, 0x1a0, 0x1d3, 0xfe),
)
MODE_OPS = ("488d05", "488d3d", "488d0d", "4c8d05", "ff15")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def after(raw, offset, pattern):
    op = bytes.fromhex(pattern)
    require(raw[offset:offset+len(op)] == op, f"opcode at {offset:#x}")
    return offset + len(op)


def operand(raw, offset, op):
    return struct.unpack_from("<i", raw, after(raw, offset, op))[0]


def relative(raw, base, offset, op):
    pos = after(raw, offset, op)
    return base + pos + 4 + struct.unpack_from("<i", raw, pos)[0]


def table(image, raw, phase):
    offset, lea = ((0x2f, "488d1d"), (0x15b, "488d35"))[phase]
    addr = relative(raw, START, offset, lea)
    sec = image.secs[".rodata"]
    index = addr - sec["address"]
    require(0 <= index <= sec["size"] - 36, "table bounds")
    begin = sec["offset"] + index
    cells = struct.unpack("<9i", image.data[begin:begin+36])
    offsets = tuple(addr + cell - START for cell in cells)
    require(offsets == TAGS[phase], "tag routes")
    return dict(address=hex(addr), offsets=offsets)


def phases(image, raw):
    # The niche encoding maps ordinary capacities to the block arm.
    # The other eight tags use cells one through eight.
    for pos in (0x7a, 0x147):
        after(raw, pos, "48ba01000000000000804801ca48c1f93f4821d1")
    after(raw, 0x6d, "4969c4780100004c01e8498b0f")
    after(raw, 0x12a, "4869c3780100004c01e8")
    after(raw, 0x13b, "48894c2410498b8f78010000")
    after(raw, 0x8e, "4863148b4801da")
    after(raw, 0x162, "4863148e4801f2")
    out = []
    for i, (vote, timeout, current, entry) in enumerate((
            (0x40, 0xba, 0x95, 0x47), (0x172, 0x17b, 0x169, 0x1d3))):
        after(raw, vote, "4883c048")
        after(raw, timeout, "4883e880")
        require(operand(raw, current, "498d8e") == 0x380, "state round")
        after(raw, current+7, "ffe2")
        after(raw, entry, "488b314c89f7")
        require(relative(raw, START, entry+6, "e8") == 0x2e11140, "membership")
        out.append(table(image, raw, i))
    require(operand(raw, 0x134, "498d8f") == STRIDE, "stride")
    after(raw, 0xc0, "498d4f50")
    require(operand(raw, 0x1a0, "4981c7") == STRIDE + 0x50, "certificate")
    for start in (0x9e, 0x184):
        after(raw, start, "48b80100000000000080")
    after(raw, 0xa8, "493987a80000007415498d87a8000000")
    after(raw, 0xc6, "498d471848b9010000000000008049394f18498d4f20480f45c84883c140")
    after(raw, 0x18e, "493987200200007415498d8720020000")
    after(raw, 0x1ac, "498d879001000048b9010000000000008049398f90010000498d8f98010000480f45c84883c140")
    # Short forward and backward jumps from the per-tag arms.
    for pos, dest in ((0xb8, 0xca), (0xbe, 0x44), (0xc4, 0x47), (0x179, 0x1d3),
                      (0x182, 0x1d3), (0x19e, 0x1b3), (0x1aa, 0x1d3)):
        step = after(raw, pos, "eb")
        require(step + 1 + struct.unpack_from("<b", raw, step)[0] == dest, "arm edge")
    require(relative(raw, 0, 0xe4, "e9") == 0x47, "block edge")
    return out


def rejection(image, raw):
    # The first rejection delegates to a helper. The later path contains
    # the corresponding five references in the caller itself.
    slot = relative(raw, START, 0xe9, "ff15")
    require(image.slots.get(slot) == hex(MODE), "build-mode helper")
    require(image.fdes[MODE]["end"] == MODE+107, "helper extent")
    helper = image.body(MODE, 107)
    a = [relative(helper, MODE, p, k) for p, k in zip((29, 51, 58, 65, 82), MODE_OPS)]
    b = [relative(raw, START, p, k) for p, k in zip((514, 536, 553, 560, 567), MODE_OPS)]
    require(a == b == [0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0], "once bindings")
    require(relative(helper, MODE, 0, "8b05") == relative(raw, START, 486, "8b05") == a[1], "once guard")
    require(image.slots.get(a[-1]) == "0x5c87d50", "once call")
    for off in (0xf7, 0x1f8):
        require(relative(raw, START, off, "e8") == 0x230bc90, "drop target")
    return dict(helper=hex(MODE), slot=hex(slot), bindings=list(map(hex, a)))


def round_sources(raw, phase, offsets):
    """Decode displacements only after phases() checks the instruction forms."""
    def signed(pos, width=1):
        return int.from_bytes(raw[pos:pos+width], "little", signed=True)

    def message(displacement):
        require(0 <= displacement <= STRIDE-8 and displacement % 8 == 0, "round displacement")
        return f"message+{displacement:#x}"

    # In the second loop r15 still refers to the preceding row. rax already
    # points to the current row. Only r15-relative addresses need adjustment.
    if phase == 0:
        extra, fallback, direct, qc_round = signed(0xb4, 4), signed(0xc9), signed(0xdb), signed(0xe3)
        require(signed(0xab, 4) == extra and signed(0xd7) == fallback, "block offsets")
        certificate = signed(0xc3)
        state = signed(0x98, 4)
        vote, timeout, unchecked, current, cert_arm = 0x40, 0xba, 0x5a, 0x47, 0xc0
    else:
        extra = signed(0x19a, 4) - STRIDE
        fallback = signed(0x1af, 4) - STRIDE
        direct = signed(0x1c7, 4) - STRIDE
        qc_round = signed(0x1d2)
        require(signed(0x191, 4) - STRIDE == extra and signed(0x1c0, 4) - STRIDE == fallback,
                "block offsets")
        certificate = signed(0x1a3, 4) - STRIDE
        state = signed(0x16c, 4)
        vote, timeout, unchecked, current, cert_arm = 0x172, 0x17b, 0xfe, 0x1d3, 0x1a0
    arms = {unchecked: "-", vote: message(signed(vote+3)), timeout: message(-signed(timeout+3)),
            cert_arm: message(certificate), current: f"state+{state:#x}"}
    # A direct certificate takes precedence regardless of an extra certificate.
    blocks = [message(x + qc_round) for x in (direct, fallback, extra, direct)]
    return blocks + [arms[offset] for offset in offsets[1:]]


def fixture(path, routes):
    with path.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    names = ["block on a QC", "block on a TC", "block on a TC, extra QC",
             "block on a QC, extra QC"] + [f"tag {i}" for i in range(8)]
    require(len(rows) == 24, "fixture length")
    for i, row in enumerate(rows):
        location = routes[i % 12]
        require(row["message"] == names[i % 12] and row["round at"] == location
                and row["has stake"] == ("yes" if i < 12 else "no")
                and row["left of 3"] == ("3" if i < 12 or location == "-" else "0"), "fixture")
    return routes


def section(image, name):
    sec = image.secs[name]
    return sec["address"], image.data[sec["offset"]:sec["offset"]+sec["size"]]


def imports(image):
    _, strings = section(image, ".dynstr")
    _, symbols = section(image, ".dynsym")
    result = {}
    for name, kind in ((".rela.dyn", 6), (".rela.plt", 7)):
        _, entries = section(image, name)
        for addr, info, _ in struct.iter_unpack("<QQq", entries):
            if (info & 0xffffffff) != kind:
                continue
            at = struct.unpack_from("<I", symbols, (info >> 32)*24)[0]
            label = strings[at:strings.index(b"\0", at)].decode()
            if (kind == 6 and label in ("memcpy", "memmove")) or (kind == 7 and label == "_Unwind_Resume"):
                require(label not in result, "duplicate import")
                result[label] = addr
    return result


def compaction(image, raw):
    # A failed membership test ends the untouched prefix. After that point
    # the same test branches on success to a copy into an earlier hole.
    after(raw, 0x13, "488b6f104885ed")
    require(relative(raw, 0, 0x1a, "0f84") == relative(raw, 0, 0x67, "0f84") == 0x248,
            "empty and unchanged")
    after(raw, 0x52, "84c0")
    after(raw, 0x1de, "84c0")
    require(relative(raw, 0, 0x54, "0f84") == 0xe9 and
            relative(raw, 0, 0x1e0, "0f85") == 0xfe, "membership branches")
    after(raw, 0x5a, "49ffc44981c778010000")
    after(raw, 0xef, "498d5c24014c89ff")
    after(raw, 0xfe, "4969fc780100004c01efba780100004c8b7c24104c89fe")
    after(raw, 0x11b, "49ffc448ffc34839eb")
    require(relative(raw, 0, 0x124, "0f83") == 0x23f, "write length")
    require(relative(raw, 0, 0x1fd, "e9") == 0x11e, "advance read index")
    after(raw, 0x23f, "488b4424084c896010")
    # Three cleanup paths copy the untouched suffix. A destructor failure
    # after the first hole increments the read index before moving the tail.
    after(raw, 0x257, "eb0aeb084989c648ffc3eb034989c6")
    after(raw, 0x266, "4829dd4869f3780100004c01ee4969fc780100004c01ef4869d578010000")
    after(raw, 0x28a, "4c01e5488b442408488968104c89f7")
    symbols = imports(image)
    for pos, name in ((0x115, "memcpy"), (0x284, "memmove")):
        require(relative(raw, START, pos, "ff15") == symbols.get(name), name)
    resume = relative(raw, START, 0x299, "e8")
    base, plt = section(image, ".plt")
    require(base <= resume <= base + len(plt)-6 and
            relative(plt, base, resume-base, "ff25") == symbols.get("_Unwind_Resume"), "resume")
    sites = image.frame(START)["sites"]
    require([(a,b,c) for a,b,c,_ in sites if c] ==
            [(0xf4, 8, 0x259), (0x1d6, 8, 0x263), (0x1f0, 13, 0x25b), (0x218, 37, 0x257)],
            "exception routes")
    return dict(stride=STRIDE, resume=hex(resume), imports={k: hex(v) for k, v in symbols.items()})


def inspect_filter(image):
    require(image.fdes[START]["end"] == START+SIZE, "filter extent")
    raw = image.body(START, SIZE)
    tables = phases(image, raw)
    first, later = [round_sources(raw, i, t["offsets"]) for i, t in enumerate(tables)]
    require(first == later, "phase disagreement")
    return dict(node=uc.SHA256, start=START, end=START+SIZE, digest=sha256(raw).hexdigest(),
                routes=fixture(ROOT / "research/work-items/RE-008-node115-consensus-event-loop/filter.tsv", first),
                tables=tables, mode=rejection(image, raw),
                compaction=compaction(image, raw), exception_sites=image.frame(START)["sites"])


# Recorded layout choices. The two call roles are opaque: matching the
# caller does not match either implementation.
TABLE_BASE = 0x5ea6cc
ROLES = {
    50: "tables", 78: "member", 235: "mode helper", 248: "drop", 279: "memcpy",
    350: "tables", 474: "member", 488: "mode", 505: "drop", 517: "mode",
    539: "mode", 556: "once table", 563: "once location", 569: "once call",
    646: "memmove", 666: "resume",
}


def materialize(image, raw, compiler):
    """Use the compiler's cases unchanged. Neither table nor the filter text is read."""
    RULES = builder.RULES
    require(len(raw) == SIZE, "object extent")
    require(compiler["fields"] == [dict(offset=p, kind=k, addend=a)
                                   for p, (k, a, _) in RULES.items()], "compiler fields")
    symbols = imports(image)
    helper = image.body(MODE, 107)
    once = [relative(helper, MODE, pos, op) for pos, op in
            zip((29, 51, 58, 65, 82), MODE_OPS, strict=True)]
    require(once[1] == once[0]+24 and image.slots.get(once[4]) == "0x5c87d50", "mode references")
    mode_slot, = [addr for addr, dest in image.slots.items() if dest == hex(MODE)]
    base, plt = section(image, ".plt")
    resume, = [base + i for i in range(0, len(plt)-5, 16)
               if plt[i:i+2] == b"\xff\x25" and relative(plt, base, i, "ff25") == symbols["_Unwind_Resume"]]
    addresses = {"tables": TABLE_BASE, "member": 0x2e11140, "mode helper": mode_slot,
                 "drop": 0x230bc90, "mode": once[0], "once table": once[2],
                 "once location": once[3], "once call": once[4], "resume": resume, **symbols}
    require(image.fdes[addresses["member"]]["end"] == addresses["member"]+427 and
            image.fdes[addresses["drop"]]["end"] == addresses["drop"]+775, "callee extents")
    code, data, records = bytearray(raw), bytearray(), []
    for field in compiler["fields"]:
        pos = field["offset"]
        require(raw[pos:pos+4] == bytes(4), "compiler placeholder")
        role = ROLES[pos]
        struct.pack_into("<i", code, pos, addresses[role] + field["addend"] - START - pos)
        records.append(dict(offset=pos, role=role, address=hex(addresses[role])))
    require(len(compiler["tables"]) == 2, "table count")
    for table, ref in zip(compiler["tables"], (50, 350), strict=True):
        require(table["reference"] == ref and table["table_offset"] == len(data)
                and len(table["offsets"]) == 9, "table extent")
        address = TABLE_BASE + len(data)
        require(START + ref + 4 + struct.unpack_from("<i", code, ref)[0] == address, "table base")
        for offset in table["offsets"]:
            require(0 <= offset < SIZE, "case extent")
            data.extend(struct.pack("<i", START + offset - address))
    return bytes(code), bytes(data), records


def compare(image, raw, compiler):
    code, data, records = materialize(image, raw, compiler)
    target = image.body(START, SIZE)
    require(code == target, "placed code")
    sec = image.secs[".rodata"]
    start = TABLE_BASE - sec["address"]
    require(0 <= start <= sec["size"] - len(data), "data extent")
    at = sec["offset"] + start
    require(image.data[at:at+len(data)] == data, "placed tables")
    f = compiler["frame"]
    node = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    require(set(f) == {"start", "range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters"}
            and all(f[k] == node[k] for k in f if k != "start"), "frame")
    report = dict(source_sha256=sha256(raw).hexdigest(), raw_equal=sum(a == b for a, b in zip(raw, target)),
                  linked_sha256=sha256(code).hexdigest(), tables_sha256=sha256(data).hexdigest(),
                  bindings=records)
    return code, data, report


def calculate(image):
    result = inspect_filter(image)
    raw = (HERE / "object.bin").read_bytes()
    compiler = json.loads((HERE / "compiler.json").read_bytes())
    code, data, result["compiler"] = compare(image, raw, compiler)
    require(code == (HERE / "linked.bin").read_bytes(), "stored code")
    require(data == (HERE / "tables.bin").read_bytes(), "stored tables")
    return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        raw, compiler = builder.compile_object(uc)
        require(raw == (HERE / "object.bin").read_bytes(), "rebuilt code")
        require(compiler == json.loads((HERE / "compiler.json").read_bytes()), "rebuilt metadata")
    if args.test_model:
        builder.compile_test()
    result = calculate(uc.load_target())
    require(json.loads(json.dumps(result)) == json.loads((HERE/"records.json").read_bytes()), "record drift")
    print("Consensus filter: 608 -> 670 bytes, 18 exact switch cells and unwind checked")
