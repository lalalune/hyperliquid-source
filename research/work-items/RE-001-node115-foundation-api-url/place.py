"""Place the two formatters from compiler sections, without target code operands."""
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
STD = HERE.parent / "RE-002-node115-std-vtable-link/linked-comparison.json"


def object_inputs(build, display, socket):
    labels = []
    table = []
    for pos, kind, addend, (_, section, value) in build.operands(display):
        if (kind, addend) != (2, -4):
            raise ValueError("unexpected Display field")
        if section == ".rodata" + display[len(".text"):]:
            for off, typ, delta, (_, text, base) in build.operands(section):
                if typ != 2 or text != display or off != 4 * len(table):
                    raise ValueError("foreign jump table")
                table.append(base + delta - off)
            jump = pos
        else:
            labels.append([pos, build.data[section][value:].decode("ascii")])
    calls = []
    for pos, kind, addend, (name, _, value) in build.operands(socket):
        if (kind, addend, value) != (9, -4, 0):
            raise ValueError("unexpected socket field")
        calls.append([pos, name])
    if (len(labels), len(table), len(calls)) != (6, 6, 2):
        raise ValueError("incomplete fields")
    return dict(labels=labels, arms=table, jump=jump, calls=calls)


def place(image, inputs, display, socket):
    ro = image.named[".rodata"]
    start = ro["address"]
    data = image.blob[ro["offset"]:ro["offset"] + ro["size"]]

    def unique(literal):
        if data.count(literal) != 1:
            raise ValueError("ambiguous route data")
        return start + data.index(literal)

    # Each table word plus the table base must point at a compiler arm.
    tables = []
    first = 0x1551630 + inputs["arms"][0]
    for i, (word,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        address = start + i * 4
        if word + address == first:
            expected = struct.pack("<6i", *(0x1551630 + a - address for a in inputs["arms"]))
            if data[i*4:i*4+24] == expected:
                tables.append(address)
    table, = tables
    fields = {inputs["jump"]: table}
    # The five byte-aligned non-mergeable sections follow object order.
    labels = {s.encode(): p for p, s in inputs["labels"]}
    packed = [b"Xyz", b"XyzTestnet", b"XyzSandbox", b"Local", b"Custom"]
    address = unique(b"".join(packed))
    for label in packed:
        fields[labels[label]] = address
        address += len(label)
    public = b"XyzSandboxPublic"
    fields[labels[public]] = unique(public)

    std = json.loads(STD.read_bytes())
    got = image.named[".got"]
    slots = {}
    for offset, name in inputs["calls"]:
        row, = [r for r in std["records"] if r["source_symbol"] == name]
        target = int(row["id"].split("-")[-1], 16)
        slot, = [p for p, ref in image.relative().items()
                 if ref == target and got["address"] <= p < got["address"] + got["size"]]
        slots[offset] = slot

    def link(raw, address, bindings):
        body = bytearray(raw)
        for pos, dest in bindings.items():
            if body[pos:pos+4] != bytes(4):
                raise ValueError("nonzero RELA field")
            struct.pack_into("<i", body, pos, dest - 4 - address - pos)
        return body

    return link(display, 0x1551630, fields) + link(socket, 0x1560930, slots)
