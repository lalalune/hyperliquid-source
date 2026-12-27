"""Static #115 committed pair constructor. The two unwind tables differ."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as uc


def local(name):
    spec = importlib.util.spec_from_file_location("pair_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = local("build")
replay = local("replay")
need = replay.need
START = replay.START
# Compiler field, kind, symbol fragment and observed node destination or slot.
SITES = (
    (197, 4, "probe..Block", 0x4fb4830),
    (258, 4, "13clone_subtree", 0x521b8a0),
    (289, 4, "vec_deque..VecDeque", 0x584f6c0),
    (429, 9, "memcpy", 0x64df508),
    (517, 9, "_rjem_malloc", 0x64df480),
    (575, 4, "probe..Block", 0x4fb4830),
    (674, 9, "memcpy", 0x64df508),
    (776, 9, "_rjem_malloc", 0x64df480),
    (803, 9, "memcpy", 0x64df508),
    (843, 9, "handle_alloc_error", 0x64df490),
    (861, 9, "handle_alloc_error", 0x64df490),
    (870, 2, "anon.", 0x64a3eb8),
    (876, 9, "unwrap_failed", 0x64df830),
    (904, 4, "probe..Signed", 0x4f35b70),
    (912, 4, "Vec$LT$rows..Item", 0x4f2d8f0),
    (920, 9, "panic_in_cleanup", 0x64df4c0),
    (933, 4, "ArcInner$LT$probe..Commit", 0x4f353a0),
    (950, 9, "9drop_slow", 0x64e4fa0),
    (963, 9, "panic_in_cleanup", 0x64df4c0),
    (976, 4, "ArcInner$LT$alloc..vec..Vec$LT$rows..Item", 0x4f2f630),
    (989, 4, "Option$LT$$LP$probe..Signed", 0x4f35d10),
    (997, 4, "_Unwind_Resume", 0x63f0a50),
    (1003, 9, "panic_in_cleanup", 0x64df4c0),
    (1009, 9, "panic_in_cleanup", 0x64df4c0),
)


def place(raw, meta):
    need(len(raw) == 1013, "compiler extent")
    code = bytearray(raw)
    bindings = {}
    for (offset, kind, role, addr), field, symbol in zip(
            SITES, meta["fields"], meta["symbols"], strict=True):
        need(field == dict(offset=offset, kind=kind, addend=-4), "compiler field")
        need(role in symbol and bindings.setdefault(addr, symbol) == symbol, "compiler symbol")
        need(raw[offset:offset+4] == bytes(4), "placeholder")
        struct.pack_into("<i", code, offset, addr - START - offset - 4)
    need(len(set(bindings.values())) == len(bindings), "ambiguous binding")
    return bytes(code)


def compare_unwind(image, meta):
    node = json.loads(json.dumps(image.frame(START), default=bytes.hex))
    model = meta["frame"]
    diff = [k for k in uc.FIELDS if model[k] != node[k]]
    need(diff == ["lsda"] and model["filters"] == node["filters"], "unwind fields")
    routes = []
    for (a, n, p, action), (b, m, q, other) in zip(model["sites"], node["sites"], strict=True):
        need((a, n, action) == (b, m, other), "call-site range or action")
        if p != q:
            routes.append([a, p, q])
    need(routes == [[908, 1007, 1001], [945, 1007, 1001],
                    [970, 1001, 1007], [980, 1007, 1001]], "cleanup routing")
    differences = [[i, x, y] for i, (x, y) in enumerate(zip(bytes.fromhex(model["lsda"]),
                                                          bytes.fromhex(node["lsda"]), strict=True)) if x != y]
    need(differences == [[62, 239, 233], [74, 239, 233], [80, 233, 239], [86, 239, 233]], "LSDA bytes")
    for offset in (1001, 1007):
        addr = START + offset
        call = image.body(addr, 6)
        need(call[:2] == b"\xff\x15" and addr + 6 + struct.unpack_from("<i", call, 2)[0] == 0x64df4c0,
             "panic slot")
    return dict(result="landing-pads", node_sites=node["sites"], node_lsda=node["lsda"],
                routes=routes, differences=differences)


def check(image, raw, meta):
    code = place(raw, meta)
    need(image.fdes[START]["end"] == START + len(code), "node extent")
    target = image.body(START, len(code))
    need(target == code, "placed code")
    need(sum(x == y for x, y in zip(raw, target, strict=True)) == 923, "raw count")
    call = image.body(0x2e16114, 6)
    need(image.fdes[0x2e157c0]["end"] == 0x2e157c0 + 16437 and call[:2] == b"\xff\x15"
         and 0x2e1611a + struct.unpack_from("<i", call, 2)[0] == 0x64e87a8, "mempool caller")
    for slot, dest in ((0x64e87a8, START), (0x64e4fa0, 0x5a8b3e0), (0x64df480, 0x6355830),
                       (0x64df490, 0x141e251), (0x64df4c0, 0x1680cab), (0x64df830, 0x1680c10),
                       (0x64a3eb8, 0x4449e9)):
        need(image.slots[slot] == hex(dest), "helper slot")
    for addr, size in ((0x4fb4830, 1865), (0x521b8a0, 1302), (0x584f6c0, 923), (0x4f35b70, 44),
                       (0x4f2d8f0, 256), (0x4f353a0, 95), (0x4f2f630, 256), (0x4f35d10, 283),
                       (0x5a8b3e0, 155)):
        need(image.fdes[addr]["end"] == addr + size, "helper extent")
    loc = image._offset(".data.rel.ro", 0x64a3eb8)
    need(struct.unpack_from("<QII", image.data, loc+8) == (90, 306, 46), "tree clone location")
    return code, compare_unwind(image, meta)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--test-model", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    raw = (HERE / "object.bin").read_bytes()
    meta = json.loads((HERE / "compiler.json").read_text())
    code, unwind = check(image, raw, meta)
    need(code == (HERE / "linked.bin").read_bytes(), "stored placement")
    report = dict(bindings=[list(s) for s in SITES], unwind=unwind, replay=replay.cases(image.data))
    need(report == json.loads((HERE / "records.json").read_text()), "record drift")
    if args.rebuild:
        body, compiled = builder.build(uc)
        need(body == raw and check(image, body, compiled) == (code, unwind), "rebuild")
        control, _ = builder.build(uc, control=True)
        need(control != raw, "round control")
    if args.test_model:
        builder.test_model()
    print("Commit pair: 923 raw, 917/917 outside fields, 1013/1013 placed, four LSDA differences")


if __name__ == "__main__":
    main()
