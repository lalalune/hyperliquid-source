"""Embedded #115 multisig records, outer preimages and nested payload digests."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
for sibling in ("action-named-wire", "l1-action-bodies", "order-signing", "validator-wire"):
    sys.path.insert(0, str(HERE.parent / ("RE-005-node115-" + sibling)))
import probes as named
import bodies
import orders
import validators

signing = named.signing
require = signing.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CHILD = signing.model.HEAP_BASE + 0x180000
SIG = CHILD + 0x1000


def setup(index, arm, route, specs):
    if index in orders.ARMS:
        return orders.setup(index, 5)
    if index in bodies.LAYOUTS:
        return bodies.setup(index, 7)
    if index in validators.ARMS:
        return validators.setup(index, 3 if index != 28 else 1)
    if index == 8:
        buf = bytearray(512)
        ptr = signing.model.HEAP_BASE + 0x100000
        struct.pack_into("<4Q", buf, 0, 0x6403fc0, ptr, 3, 0)
        return buf, [(ptr, bytes([255, 0, 125]))]
    return named.setup(index, arm["rust_variant"], route[3] == "User", specs, 3)


def capture(o, index, child, count, flags):
    buf, objects = child
    tag = 0 if index == 20 else 0x86+index
    raw = struct.pack("<Q", tag) + buf[:0xe8]
    sigs = b"".join(validators.signature(i) + b"padding" for i in range(count))
    wrapper = bytearray(512)
    struct.pack_into("<4Q", wrapper, 0, count, SIG, count, CHILD)
    wrapper[32:72] = bytes(range(21, 61))
    wrapper[72:104] = signing.CHAIN_ID
    storage = objects + [(CHILD, raw), (SIG, sigs)]
    wires = []
    for mode in range(4):
        named_mode, human = mode & 1, (mode >> 1) & 1
        child_wire = o.wire(tag-0x86, buf, objects, named_mode, human)
        wire = o.wire(52, wrapper, storage, named_mode, human)
        require(wire.endswith(child_wire), ("child", index, mode))
        wires.append(wire)
    body = bytes.fromhex(wires[1])
    require(body.startswith(b"\x84\xa4type\xa8multiSig"), "tag")
    status, calls = o.dispatch(52, wrapper, storage, 3, False, flags)
    require(status == 0x1a2 and len(calls) == 1, "outer recovery")
    suffix = struct.pack(">QB", signing.NONCE, bool(flags & 2))
    if flags & 2:
        suffix += bytes([3])*20
    if flags & 8:
        suffix += struct.pack(">BQ", 0, 123)
    signable = b"\x83" + body[15:]
    require(o.rig.updates[0] == signable+suffix, ("outer preimage", index, count, flags))
    status, inner = o.dispatch(tag-0x86, buf, objects, 3, True, 0)
    require(status == 0x1a2 and len(inner) == 1, ("payload recovery", index))
    return (index, count, flags, *wires, calls[0], inner[0])


def main():
    print(HERE.name, TARGET, flush=True)
    image = signing.model.load_image(expected=TARGET)
    for start in (0x2d45780, 0x3c27290):
        print("serializer", *map(hex, image.exact_fde(start)))
    o = signing.Oracle(image)
    validators.decimal_ops(o, signing.model)
    specs = signing.layouts()
    arms = [r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
            if int(r["fde_start"], 16) == signing.DISPATCH]
    routes = list(signing.routes(image))
    require(len(arms) == len(routes) == 92, "arms")
    records = []
    for i, (arm, route) in enumerate(zip(arms, routes)):
        require(int(arm["index"]) == route[0] == i, "index")
        child = setup(i, arm, route, specs)
        trials = [(i % 4, 0)] if i != 8 else [(n, f) for n in (0, 1, 10, 11, 15, 16)
                                             for f in (0, 2, 8, 10)]
        for n, f in trials:
            records.append(capture(o, i, child, n, f))
        print(i, arm["wire_name"], len(records), flush=True)
    content = signing.table("index count flags array map hex_array hex_map outer inner", records)
    file = HERE / "wrappers.tsv"
    if sys.argv[1:] == ["--write"]:
        file.write_text(content)
    require(file.read_text() == content, file.name)
    print(file.name, len(records), hashlib.sha256(content.encode()).hexdigest())


if __name__ == "__main__":
    main()
