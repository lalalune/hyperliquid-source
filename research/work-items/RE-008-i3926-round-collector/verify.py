"""Static #115 consensus summary collector comparison. Complete lengths differ."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

spec = importlib.util.spec_from_file_location("summary_build", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

START, END = 0x5ba6950, 0x5ba6e47
# Object field, node field, kind, compiler symbol fragment, observed binding.
SITES = (
    (121, 121, 4, "Iterator$GT$4next", 0x51354a0),
    (274, 277, 9, "12handle_error", 0x64df498),
    (288, 291, 9, "_rjem_malloc", 0x64df480),
    (419, 416, 4, "21do_reserve_and_handle", 0x5963a10),
    (1188, 1189, 2, "anon.", 0x64a3718),
    (1194, 1195, 9, "13unwrap_failed", 0x64df830),
    (1203, 1204, 2, "anon.", 0x64a2068),
    (1209, 1210, 9, "13unwrap_failed", 0x64df830),
    (1225, 1226, 9, "12handle_error", 0x64df498),
    (1256, 1257, 9, "_rjem_sdallocx", 0x64df4a0),
    (1264, 1265, 4, "_Unwind_Resume", 0x63f0a50),
)
CALLERS = ((0x4e2a3c0, 0x4e2a4ac, 0x4e2a4b7), (0x4e2bbb0, 0x4e2bf91, 0x4e2bfa3))


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def plain(obj):
    return json.loads(json.dumps(obj, default=bytes.hex))


def extract(files):
    objects = [uc.Object(path.read_bytes()) for path in files]
    matches = [(obj, sec, pos, size) for obj in objects for names, sec, pos, size in obj.functions()
               if any("SpecFromIter" in n and "9from_iter" in n for n in names) and size > 900]
    (obj, sec, pos, size), = matches
    need(pos == 0 and size == len(obj.section(sec)), "complete symbol")
    fields = []
    for (off, (kind, idx, add)), (_, _, expected, role, _) in zip(
            sorted(obj.relocations(sec).items()), SITES, strict=True):
        name, _, sh, _, _ = obj.syms[idx]
        symbol = obj.text(name) or obj.section_name(sh)
        need(kind == expected and add == -4 and role in symbol, f"symbol at {off}: {symbol}")
        fields.append(dict(offset=off, kind=kind, addend=add, role=role))
    return bytes(obj.section(sec)), dict(fields=fields, frame=plain(obj.frame(sec, 0)))


def call(image, address):
    instruction = image.body(address, 5)
    need(instruction[:1] == b"\xe8", "call opcode")
    return address + 5 + struct.unpack_from("<i", instruction, 1)[0]


def callers(image):
    rows = []
    for start, collect, build in CALLERS:
        end = image.fdes[start]["end"]
        need(start < collect < build < end, "caller extent")
        need(call(image, collect) == START and call(image, build) == 0x4dbffc0, "caller destinations")
        rows.append(dict(start=start, end=end, collector=collect, builder=build))
    return rows


def location(image, address, line, col):
    pointer = int(image.slots[address], 16)
    rel = image.secs[".data.rel.ro"]
    off = rel["offset"] + address - rel["address"]
    n, row, column = struct.unpack_from("<QII", image.data, off+8)
    ro = image.secs[".rodata"]
    pos = ro["offset"] + pointer - ro["address"]
    need(0 < n < 256 and image.data[pos:pos+n].endswith(b"/alloc/src/collections/btree/navigate.rs")
         and (row, column) == (line, col), "B-tree location")


def geometry(node, raw):
    # Each code sequence is checked at its own instruction boundaries.
    for body, output, key, parent, length in ((node, 441, 970, 771, 587),
                                              (raw, 447, 987, 787, 555)):
        need(body[72:83] == bytes.fromhex("488d5068488911488d5018"), "ring row")
        need(body[output:output+28] == bytes.fromhex(
            "48c1e105488b54246048895408100f284424500f1104084c896c0818"), "output row")
        for p, value in ((key, 0x378), (parent, 0x370), (length, 0x456)):
            need(struct.unpack_from("<I", body, p)[0] == value, "tree layout")
    need(node[148:155] == bytes.fromhex("498b1e4883fb02") and
         raw[148:152] == bytes.fromhex("41833e02"), "tag comparison")
    need(raw[340:343] == bytes.fromhex("498b0e") and
         node[368:371] == bytes.fromhex("4989d8"), "tag reload")


def compare(image, raw, meta):
    need(image.fdes[START]["end"] == END and len(raw) == 1270, "different extents")
    node = image.body(START, END-START)
    geometry(node, raw)
    need(meta["fields"] == [dict(offset=o, kind=k, addend=-4, role=name)
                            for o, _, k, name, _ in SITES], "compiler fields")
    # Check the two anchored sequences only. There is no global alignment.
    prefix, suffix = bytearray(raw[:130]), bytearray(raw[1185:])
    for off, pos, kind, _, dest in SITES:
        op = {2: b"\x48\x8d\x3d", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        need(raw[off-len(op):off] == node[pos-len(op):pos] == op, "instruction")
        need(raw[off:off+4] == bytes(4), "placeholder")
        need(START+pos+4+struct.unpack_from("<i", node, pos)[0] == dest, "binding")
        if off < 130:
            struct.pack_into("<i", prefix, off, dest-START-pos-4)
        if off >= 1185:
            struct.pack_into("<i", suffix, off-1185, dest-START-pos-4)
    # The two branch displacements are real differences, not relocation
    # fields. Check the exact changes as well as their end-relative targets.
    need([i for i, value in enumerate(prefix) if value != node[i]] == [68, 113],
         "prefix differences")
    for offset, distance in ((68, 105), (113, 123)):
        for body in (node, raw):
            dest = offset + 4 + struct.unpack_from("<i", body, offset)[0]
            need(len(body) - dest == distance, "branch destination")
    need(suffix == node[1186:], "cleanup sequence")
    for slot, target in ((0x64df498, 0x141e264), (0x64df480, 0x6355830),
                         (0x64df4a0, 0x635de30), (0x64df830, 0x1680c10)):
        need(image.slots.get(slot) == hex(target), "GOT slot")
    for addr, size in ((0x51354a0, 552), (0x5963a10, 142)):
        need(image.fdes[addr]["end"] == addr+size, "helper extent")
    location(image, 0x64a3718, 534, 47)
    location(image, 0x64a2068, 161, 36)
    frame = plain(image.frame(START))
    need(meta["frame"]["range"] == 1270 and frame["range"] == 1271, "frame extent")
    need(meta["frame"]["sites"] != frame["sites"], "exception difference")
    need([x[1] for x in meta["frame"]["sites"] if x[2]] ==
         [x[1] for x in frame["sites"] if x[2]] == [22, 13, 13], "cleanup widths")
    return dict(target_sha256=uc.SHA256, start=START, end=END, source_length=len(raw),
                source_sha256=digest(raw), target_body_sha256=digest(node), callers=callers(image),
                object=meta, target_sites=frame["sites"], bindings=plain(SITES))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    doc = json.loads((HERE / "records.json").read_bytes())
    raw = (HERE / "object.bin").read_bytes()
    if args.rebuild:
        need(builder.compile_objects(extract) == (raw, doc["object"]), "rebuild")
        control, _ = builder.compile_objects(extract, True)
        need(len(control) == 1274 and control[75] == 96, "stride control")
    if args.test_model:
        builder.test_model()
    need(compare(uc.load_target(), raw, doc["object"]) == doc, "record mismatch")
    print("Projection: 1270 Rust bytes versus 1271 in node, no aligned credit")
