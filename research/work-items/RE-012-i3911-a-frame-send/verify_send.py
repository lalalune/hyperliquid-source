"""Check the metered frame handoff at server.rs:613 without executing the capture."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import (Object, Units, SHA256, compare, displacement, eh_frame_records,
                   image, require, row, sections, sha, stable)

SEND, BLOCK = 0x2cede00, 0x2cd01d0
LOCATION, UNWIND = 0x644ee98, 0x63f0a50
DESTS = {
    SEND: [BLOCK, 0x64df4a0, 0x64e02e8, 0x64df4a0, UNWIND],
    BLOCK: [0x64df480, 0x64df490, LOCATION, 0x64df520],
}
GOT = {
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64e02e8: ("7process5abort", 0x5c9b050),
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df490: ("18handle_alloc_error", 0x141e251),
    0x64df520: ("panic_const_add_overflow", 0x1681da0),
}


class Channel(Units):
    binary = "driver"

    def __init__(self, path):
        self.all = {}
        root, = (path / "release/deps").glob("driver-*.driver.*.rcgu.o")
        obj = Object(root)
        for name, sec, pos, size, kind in obj.symbols:
            if name and sec:
                self.all.setdefault(name, []).append((obj, sec, pos, size, kind))

    def sender(self):
        name, = (n for n in self.all if n.startswith("_ZN6driver7channel") and "11send_status17h" in n)
        return self.func(None, (name, "", 0, 0, 2))


def caller(im):
    require(im.exact_fde(0x2af9c10) == (0x2af9c10, 0x2afa13f), "listener FDE")
    for pc, dest in [(0x2af9c75, 0x2b788e0), (0x2af9d71, SEND)]:
        raw = im.read(pc, 5)
        require(raw[0] == 0xe8 and displacement(pc, raw, 1) == dest, "listener edge")
    require(im.read(0x2af9d36, 4).hex() == "84c07415" and
            im.read(0x2af9d4f, 22).hex() == "4c897424404c896424484c896c2450488dbbe8000000", "handoff")
    site = displacement(0x2af9d65, im.read(0x2af9d65, 7), 3)
    path, line, col = im.location(site, im.relative())
    require(site == 0x6448250 and (path, line, col) == ("node/src/consensus/server.rs", 613, 50), "site")
    return dict(address=site, path=path, line=line, column=col, call=0x2af9d71)


def validate(im, pc, code, edge, dest):
    off, kind, add, sym = (edge[k] for k in ("offset", "kind", "addend", "symbol"))
    require(add == -4 and displacement(pc, code, off) == dest == edge["destination"], "redirect")
    if dest in GOT:
        suffix, target = GOT[dest]
        require(kind == 9 and sym.endswith(suffix) and im.relative()[dest] == edge["target"] == target, "slot")
    elif dest == BLOCK:
        require(kind == 4 and sym.endswith("mpsc4list11Tx$LT$T$GT$10find_block"), "queue helper")
    elif dest == UNWIND:
        stub = im.read(UNWIND, 6)
        require(kind == 4 and stub[:2] == b"\xff\x25" and displacement(UNWIND, stub, 2) == 0x64ee178 and
                im.imports[0x64ee178] == sym == "_Unwind_Resume", "unwind")
    else:
        path, line, col = im.location(LOCATION, im.relative())
        require(dest == LOCATION and kind == 2 and path.endswith("/tokio/src/sync/mpsc/block.rs")
                and (line, col) == (361, 36) and edge["location"]["target"] == path, "overflow location")


def source_location(im, units, owner, sym):
    obj, sec, start = units.data(owner, sym)
    zero, length, line, col = struct.unpack("<QQII", obj.data[sec][start:])
    (off, kind, add, file), = obj.rela(sec)
    require((zero, off, kind, line, col) == (0, start, 1, 361, 36), "source coordinate")
    obj, sec, pos = units.data(obj, file)
    path = obj.data[sec][pos+add:pos+add+length].decode()
    suffix = "tokio-1.53.1/src/sync/mpsc/block.rs"
    require(path.endswith(suffix), "Tokio module")
    target, _, _ = im.location(LOCATION, im.relative())
    return dict(source_suffix=suffix, target=target, line=line, column=col, path_equal=False)


def run(work):
    im, units = image(), Channel(work)
    send = units.sender()
    block = units.child(send, 115, "10find_block")
    fdes = {f["start"]: f for f in eh_frame_records(im.blob, sections(im.blob))[1] if f["start"] in DESTS}
    records, bodies = [], []
    for pc, fn in [(SEND, send), (BLOCK, block)]:
        obj, name, sec, src = fn
        rec = row(im, units, pc, fn, sum(map(len, bodies)))
        require(rec["comparison"] and rec["comparison"]["relocation_qualified"], "body")
        target = bytes.fromhex(rec["target"])
        rec["bindings"] = []
        for field, dest in zip(obj.rela(sec), DESTS[pc], strict=True):
            off, kind, add, sym = field
            edge = dict(offset=off, kind=kind, addend=add, symbol=stable(sym[0]), destination=dest)
            if dest in GOT:
                edge["target"] = im.relative()[dest]
            if dest == LOCATION:
                edge["location"] = source_location(im, units, obj, sym)
            validate(im, pc, target, edge, dest)
            rec["bindings"].append(edge)
        section = ".gcc_except_table." + name
        raw = obj.data.get(section, b"")
        addr = fdes[pc]["lsda"]
        require(not list(obj.rela(section)) and
                ((pc == SEND and len(raw) == 16 and im.read(addr, 16) == raw)
                 or (pc == BLOCK and addr is None and not raw)), "exception table")
        rec["lsda"] = dict(address=addr, raw=raw.hex())
        bodies.append(src)
        records.append(rec)
    require(send[3][248:251] == im.read(0x2cedef8, 3) == b"\xff\x51\x08", "wake slot")
    return dict(target_sha256=SHA256, caller=caller(im), records=records,
                wake=dict(call=0x2cedef8, slot=8, runtime_target=None)), b"".join(bodies)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data, binary = run(args.work)
    print(HERE.name, SHA256)
    for rec in data["records"]:
        print(hex(rec["start"]), rec["source_size"], "bytes,", len(rec["bindings"]), "fields,",
              rec["comparison"]["raw_equal_bytes"], "raw equal")
    for name, content in [("records.json", json.dumps(data, indent=2, sort_keys=True) + "\n"), ("rebuilt.hex", binary.hex() + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        else:
            require((HERE / name).read_text() == content, name)
    print("Queue helper uncredited. Panic path prefix differs. Waker method is dynamic.")
