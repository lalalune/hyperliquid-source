"""Compare the whole #115 batch loop, keeping the differing extents separate."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc


def load(name):
    spec = importlib.util.spec_from_file_location("batch_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("build")
START = 0x2705af0
# Each entry lists a compiler role, kind, node destination, object offsets
# and node offsets. These are groups, not a global alignment of the bodies.
GROUPS = {
    "arc": ("9drop_slow", 9, 0x64e4cb8, [91, 415, 454, 1183, 1222], [91, 412, 454, 1183, 1222]),
    "parent": ("types..Justification", 4, 0x2780350, [121, 791], [121, 809]),
    "copy": ("memcpy", 9, 0x64df508, [158, 858, 1313, 1522], [163, 881, 1306, 1489]),
    "compare": ("memcmp", 9, 0x64dfb50, [376, 1144], [373, 1144]),
    "search": ("4find", 4, 0x24c5ba0, [510, 1274], [508, 1267]),
    "release": ("_rjem_sdallocx", 9, 0x64df4a0, [778, 955, 997, 1407, 1631, 1665, 1766, 1889],
                [796, 985, 1027, 1597, 1625, 1746, 1825, 1954]),
    "admit": ("5admit", 4, 0x2786870, [1333], [1329]),
    "panic": ("panic_in_cleanup", 9, 0x64df4c0, [1820, 1980, 1986, 1992], [1884, 2044, 2050, 2056]),
    "rows": ("Vec$LT$$LP$", 4, 0x2776e90, [1836], [1900]),
    "block": ("drop_in_place$LT$types..Signed", 4, 0x2778410, [1902], [1967]),
    "guard": ("InPlaceDrop", 4, 0x27755c0, [1917], [1982]),
    "resume": ("_Unwind_Resume", 4, 0x63f0a50, [1925], [1990]),
    "accepted": ("drop_in_place$LT$types..VerifiedPayload", 4, 0x27807e0, [], []),
}
HELPERS = {
    "rows": (256, [(52, "arc"), (136, "release"), (187, "release"), (196, "resume"), (252, "panic")]),
    "block": (44, [(27, "release"), (40, "parent")]),
    "guard": (119, [(49, "accepted"), (96, "accepted"), (109, "resume"), (115, "panic")]),
}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def frame(image, addr):
    return json.loads(json.dumps(image.frame(addr), default=bytes.hex))


def fields(body, observed, expected):
    names = {}
    for f, (offset, group) in zip(observed, sorted(expected), strict=True):
        label, kind, _, _, _ = GROUPS[group]
        need((f["offset"], f["kind"], f["addend"]) == (offset, kind, -4), "compiler field")
        need(label in f["symbol"] and names.setdefault(group, f["symbol"]) == f["symbol"], "symbol")
        need(body[offset:offset+4] == bytes(4), "placeholder")


def cleanup(image, name, info):
    size, sites = HELPERS[name]
    addr = GROUPS[name][2]
    body = bytes.fromhex(info["body"])
    need(len(body) == size and image.fdes[addr]["end"] == addr+size, "cleanup size")
    fields(body, info["fields"], sites)
    linked = bytearray(body)
    for pos, role in sites:
        struct.pack_into("<i", linked, pos, GROUPS[role][2] - addr - pos - 4)
    need(linked == image.body(addr, size), "cleanup bytes")
    target = frame(image, addr)
    need(all(target[k] == info["frame"][k] for k in (*uc.FIELDS, "sites", "filters")), "cleanup unwind")


def compare(image, body, meta):
    need(len(body) == 1996 and image.fdes[START]["end"] == START + 2060, "extents")
    for pc, dest in ((0x2e0a56e, 0x231b6f0), (0x231b71c, START)):
        call = image.body(pc, 5)
        need(call[0] == 0xe8 and pc + 5 + struct.unpack_from("<i", call, 1)[0] == dest, "caller")
    for start, size in ((0x2e098e0, 30816), (0x231b6f0, 303), (0x2780350, 443),
                        (0x24c5ba0, 477), (0x2786870, 425), (0x27807e0, 288)):
        need(image.fdes[start]["end"] == start + size, "helper range")
    for slot, dest in ((0x64e4cb8, 0x5a8e7c0), (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)):
        need(image.slots[slot] == hex(dest), "slot")
    fields(body, meta["fields"], [(pos, role) for role, group in GROUPS.items() for pos in group[3]])
    node = image.body(START, 2060)
    for _, kind, addr, _, offsets in GROUPS.values():
        for j in offsets:
            if kind == 4:
                need(node[j-1] == 0xe8, "direct call")
            else:
                need(node[j-2:j] == b"\xff\x15" or node[j-3:j] in (b"\x4c\x8b\x25", b"\x4c\x8b\x35"), "slot use")
            need(START + j + 4 + struct.unpack_from("<i", node, j)[0] == addr, "node binding")
    want = frame(image, START)
    diff = [k for k in uc.FIELDS if want[k] != meta["frame"][k]]
    need(meta["frame"]["range"] == len(body) and diff == ["range", "cfa", "lsda"], "unwind")
    for name in HELPERS:
        cleanup(image, name, meta["helpers"][name])
    return dict(node_sha256=hashlib.sha256(node).hexdigest(), object_sha256=hashlib.sha256(body).hexdigest(),
                unequal=diff, node_sites=want["sites"], compiler=meta,
                groups={k: list(row) for k, row in GROUPS.items() if row[3]})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    body = (HERE / "object.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text())
    record = doc["comparison"]
    need(compare(image, body, record["compiler"]) == record, "record drift")
    if args.rebuild:
        (raw, meta), (other, control) = builder.objects(uc)
        need(body == raw and compare(image, raw, meta) == record, "rebuild")
        need(len(other) == 1206 and sum("4find" in f["symbol"] for f in control["fields"]) == 1,
             "single search control")
    if args.test_model:
        builder.test_model(load("fixtures"), doc["cases"])
    print("Batch: 1996 vs 2060, three existing cleanup bodies and unwind equal, no aligned credit")


if __name__ == "__main__":
    main()
