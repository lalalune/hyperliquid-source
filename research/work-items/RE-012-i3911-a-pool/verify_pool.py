"""Static #115 constructor, caller, and observer stream release proof."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import (POOL, DESTS, SHA256, PoolUnits, bind, compare, controls, displacement,
                   eh_frame_records, image, require, row, sections, select, sha, stable, unwind)

STREAM = 0x4770830
OBSERVER = 0x4770650
REGISTRATION = 0x47706e0
WRITER = 0x4770570
FREE = 0x64df4a0
RELEASE = 0x64e10a0
PANIC = 0x64df4c0
RESUME = 0x63f0a50
# Ordered by the emitted object's operand offsets, including the tail jump.
EDGES = {
    STREAM: [WRITER, FREE, RELEASE, FREE, FREE, REGISTRATION, PANIC, FREE, RESUME],
    OBSERVER: [FREE, FREE, FREE, STREAM, STREAM, STREAM, RESUME, PANIC],
    REGISTRATION: [RELEASE, FREE, FREE, RESUME],
}
GOT = {
    0x64df6e8: ("12format_inner", 0x141e3a0),
    0x64e1020: ("8Observer3new", 0x1548bb0),
    FREE: ("_rjem_sdallocx", 0x635de30),
    RELEASE: ("registration..Registration$u20$as$u20$core..ops..drop..Drop$GT$4drop", 0x1570bf0),
    PANIC: ("16panic_in_cleanup", 0x1680cab),
}
LOCAL = {
    STREAM: "option..Option$LT$node115_base..daily_liner..DailyLiner$GT$$GT$",
    WRITER: "drop_in_place$LT$node115_base..record_writer..RecordWriter$GT$",
    REGISTRATION: "drop_in_place$LT$node115_base..registration..Registration$GT$",
}


def check_edge(im, pc, code, rel, dest):
    off, kind, add, symbol = rel
    name = stable(symbol[0])
    require(add == -4 and displacement(pc, code, off) == dest, "redirected operand")
    if dest in GOT:
        fragment, expected = GOT[dest]
        require(kind == 9 and fragment in name and im.relative()[dest] == expected, "GOT")
        target = expected
    elif dest == RESUME:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b"\xff\x25" and slot == 0x64ee178 and
                im.imports[slot] == name == "_Unwind_Resume", "resume import")
        target = name
    else:
        require(kind == 4 and LOCAL[dest] in name, "wrong local callee")
        target = dest
    return dict(offset=off, symbol=name, operand=dest, target=target)


def caller(im):
    start, end = im.exact_fde(0x2afa140)
    require(end == 0x2afae1e, "server poll extent")
    init = im.read(0x2afa206, 36)
    require(init[:10] == bytes.fromhex("488dbb10010000488d0d") and
            init[14:32] == bytes.fromhex("be20000000ba0400000041b80d000000ff15"),
            "pool destination and limits")
    name = displacement(0x2afa206, init, 10)
    require(name == 0x60613a and im.read(name, 13) == b"consensus_rpc", "pool label")
    for pc, slot, target in [(0x2afa224, 0x64e7520, POOL), (0x2afa691, 0x64e7528, 0x4770f40),
                             (0x2afa749, 0x64e7530, 0x5a77000)]:
        call = im.read(pc, 6)
        require(call[:2] == b"\xff\x15" and displacement(pc, call, 2) == slot
                and im.relative()[slot] == target, "RPC edge")
    # These are assertions about the capture, never compiler inputs.
    spans = {
        0x2afa5ff: "664183fd0175634489f8c1e81066898424a9000000488b442420488b4c242648898424ab00000048898c24b1000000b001eb41",
        0x2afa669: "4489bc24a900000031c0888424a8000000488db310010000488dbc24c0030000488d9424a8000000",
        0x2afa697: "4883bc24c0030000000f84e2030000",
        0x2afa741: "4c8d8424c0030000",
        0x2afaaac: "488d050fb7b0fd48898424a800000048c78424b00000002a000000",
        0x2afab0b: "e87035250031c9b001f0410fb00f0f85e8010000488dbc2428030000e824ecfbff",
    }
    for pc, raw in spans.items():
        require(im.read(pc, len(raw)//2).hex() == raw, f"RPC site {pc:#x}")
    message = im.read(0x6061c2, 42)
    require(message == b"Dropping tcp stream over concurrency limit", "overload literal")
    return dict(fde=[start, end], constructor=init.hex(), label=im.read(name, 13).decode(),
                sites={hex(k): v for k, v in spans.items()}, message=message.decode())


def run(work):
    im = image()
    units = PoolUnits(work / "named")
    pool = select(units.group, "4Pool3new", POOL)
    root = row(im, units, POOL, pool, 0)
    require(root["comparison"]["relocation_qualified"], "constructor residual")
    target = bytes.fromhex(root["target"])
    children = {}
    root["bindings"] = [bind(im, units, pool, target, rel, dest, children)
                        for rel, dest in zip(pool[0].rela(pool[2]), DESTS, strict=True)]
    root["controls"] = controls(pool, root)
    root["unwind"] = unwind(im, pool)
    require([b["operand"] for b in root["bindings"] if b.get("raw_equal") is False]
            == [0x64c5c68], "review panic Location")
    bodies = [pool[3]]
    records = [root]
    nodes = {OBSERVER: children[OBSERVER]}
    for pc in (OBSERVER, STREAM, REGISTRATION):
        fn = nodes[pc]
        info = row(im, units, pc, fn, sum(map(len, bodies)))
        require(info["comparison"]["relocation_qualified"], "drop body")
        code = bytes.fromhex(info["target"])
        info["bindings"] = []
        for rel, dest in zip(fn[0].rela(fn[2]), EDGES[pc], strict=True):
            info["bindings"].append(check_edge(im, pc, code, rel, dest))
            if dest in LOCAL:
                child = units.child(fn, rel[0], LOCAL[dest])
                require(nodes.setdefault(dest, child) == child, "inconsistent child")
        if pc == STREAM:
            fde, = (r for r in eh_frame_records(im.blob, sections(im.blob))[1] if r["start"] == pc)
            sec = ".gcc_except_table." + fn[1]
            data = fn[0].data[sec]
            require(not list(fn[0].rela(sec)) and len(data) == 32 and
                    im.read(fde["lsda"], 32) == data, "stream exception table")
            info["lsda"] = dict(address=fde["lsda"], raw=data.hex())
        bodies.append(fn[3])
        records.append(info)

    methods = {
        0x4770550: [FREE],
        0x476fee0: [0x4771660, FREE, FREE, RESUME],
        0x4771660: [0x476f480, 0x44c834, 0x64df6e8, 0x4592b0, 0x64e1020,
                    FREE, FREE, FREE, FREE, RESUME],
    }
    for pc, edges in methods.items():
        fn = children[pc]
        info = row(im, units, pc, fn, sum(map(len, bodies)))
        require(info["comparison"]["relocation_qualified"], "method residual")
        info["bindings"] = []
        code = bytes.fromhex(info["target"])
        for rel, dest in zip(fn[0].rela(fn[2]), edges, strict=True):
            off, kind, add, symbol = rel
            if dest == 0x4771660:
                require(kind == 4 and add == -4 and displacement(pc, code, off) == dest
                        and units.child(fn, off, "Profile7compute28") == children[dest],
                        "call_once must reach the shared method")
                edge = dict(offset=off, operand=dest, symbol=stable(symbol[0]))
            elif dest == 0x476f480:
                require(kind == 2 and add == -4 and displacement(pc, code, off) == dest
                        and units.func(fn[0], symbol) == children[dest], "String adapter")
                edge = dict(offset=off, operand=dest, symbol=stable(symbol[0]))
            elif dest in (0x44c834, 0x4592b0):
                obj, sec, pos = units.data(fn[0], symbol)
                literal = b"\x0fprofiled_mutex/\xc0\x09/compute/\xc0\0"
                if dest == 0x4592b0:
                    literal = struct.pack("<d", 1.0)
                require(kind == 2 and add == -4 and displacement(pc, code, off) == dest
                        and obj.data[sec][pos:pos+len(literal)] == literal == im.read(dest, len(literal)),
                        "compute label")
                edge = dict(offset=off, operand=dest, literal=literal.hex())
            else:
                edge = check_edge(im, pc, code, rel, dest)
                if dest in (0x64df6e8, 0x64e1020):
                    require(units.child(fn, off, GOT[dest][0]) == children[GOT[dest][1]], "shared helper")
            info["bindings"].append(edge)
        bodies.append(fn[3])
        records.append(info)

    # Check the writer's identity against the previous independent unplaced
    # comparison. This compilation has a different inlining decision there.
    old = HERE.parent / "RE-012-node115-report-lines"
    writer, = (r for r in json.loads((old / "records.json").read_text())["records"]
               if r["start"] == WRITER)
    begin = writer["source_offset"]
    src = bytes.fromhex((old / "rebuilt.hex").read_text())[begin:begin+writer["source_size"]]
    require("record_writer..RecordWriter$GT$" in writer["symbol"] and
            sha(src) == writer["source_body_sha256"] and
            compare(src, im.read(WRITER, 213), writer["relocations"])["relocation_qualified"],
            "writer anchor")
    control = PoolUnits(work / "temporary")
    earlier = select(control.group, "4Pool3new", POOL)
    for u, pc, fn in [(units, WRITER, nodes[WRITER]), (control, POOL, earlier)]:
        mismatch = row(im, u, pc, fn, sum(map(len, bodies)))
        require(mismatch["comparison"] is None, "review unequal extent")
        records.append(mismatch)
        bodies.append(fn[3])
    return dict(target_sha256=SHA256, rpc=caller(im), records=records), bodies


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, bodies = run(args.work)
    for file, text in [("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"),
                       ("rebuilt.hex", "".join(b.hex()+"\n" for b in bodies))]:
        if args.write:
            (HERE / file).write_text(text)
        else:
            require((HERE / file).read_text() == text, file)
    print(HERE.name, SHA256)
    for r in result["records"]:
        print(hex(r["start"]), "target", r["end"]-r["start"], "source", r["source_size"],
              "raw equal", (r["comparison"] or {}).get("raw_equal_bytes"),
              "bound", len(r.get("bindings", [])))
