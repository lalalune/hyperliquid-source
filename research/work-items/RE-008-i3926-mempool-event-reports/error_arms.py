"""Verify the arm names without treating the complete error body as matched."""
import re
import struct
from pathlib import Path

DECLARATIONS = Path(__file__).resolve().parent.parent / "RE-001-node115-consensus-error-fields/diag.rs"


def names():
    source = DECLARATIONS.read_text().split("pub enum ConsensusError {")[1].split("\n}")[0]
    return re.findall(r"^    (\w+)", source, re.M)


def arm(instructions, start, tag, length, require):
    pos = start
    for _ in range(32):
        op = instructions[pos]
        if op.mnemonic == "lea" and op.op_str.startswith("rsi, [rip"):
            break
        if op.mnemonic == "je":
            # The cold reserve path rejoins the byte after the branch.
            dest = int(op.op_str, 16)
            for mnemonic in ("mov", "mov", "mov", "mov", "call", "mov"):
                step = instructions[dest]
                require(step.mnemonic == mnemonic, "reserve path")
                dest += step.size
            jump = instructions[dest]
            require(jump.mnemonic == "jmp" and int(jump.op_str, 16) == pos+op.size,
                    "reserve rejoins")
        else:
            require(not op.mnemonic.startswith(("j", "call", "ret")), "branch before variant name")
        pos += op.size
    else:
        raise ValueError("missing variant")
    size = instructions[pos+op.size]
    if size.mnemonic == "jmp":
        require(tag == 37 and size.op_str.startswith("0x"), "shared name length")
        size = instructions[int(size.op_str, 16)]
    require(size.mnemonic == "mov" and size.op_str.startswith("edx, ") and
            int(size.op_str.split(", ")[1], 0) == length, "variant length")
    return pos+op.size-4


def inspect(q, a, obj, sec, objects, app, pc):
    r, p, require = q.r, q.p, q.require
    names_ = names()
    native = r.body(a)
    expect = 0x5F0C44
    raw = obj.section(sec)
    body = app.body(pc, len(raw))
    require(len(native) == q.stream.target().frame(a)["range"] == 10646 and
            len(raw) == app.frame(pc)["range"] == obj.frame(sec, 0)["range"] == 10330,
            "consensus error extent")
    # Bind the entire unplaced section to this symbol in the test binary.
    # Operand values here are link checks only, never a mask across sizes.
    placed = bytearray(raw)
    for off, (kind, _, add) in obj.relocations(sec).items():
        require(kind in (2, 4, 9, 41, 42) and add == -4 and 0 <= off <= len(raw)-4 and
                raw[off:off+4] == bytes(4), "error operand")
        placed[off:off+4] = body[off:off+4]
    require(placed == body, "error section changed outside relocations")
    require(len(names_) == 46 and r.destination(native, a, 26) == expect, "tag table")
    for data in (native, raw, body):
        require(data[20:26] == bytes.fromhex("0fb607488d0d") and
                data[30:39] == bytes.fromhex("486304814801c8ffe0"), "dispatch operations")
    relocations = obj.relocations(sec)
    kind, symbol, add = relocations[26]
    owner, table, base = q.resolve(obj, symbol, objects)
    require((kind, add, base) == (2, -4, 0) and owner is obj and
            obj.section(table) == bytes(184), "object tag table")
    link = r.destination(body, pc, 26)
    local_offsets = [link+v-pc for v in struct.unpack("<46i", p.read(app, ".rodata", link, 184))]
    target_offsets = [expect+v-a for v in struct.unpack("<46i", r.read(expect, 184))]
    slots = owner.relocations(table)
    require(sorted(slots) == list(range(0, 184, 4)), "table displacements")
    for index, desired in enumerate(local_offsets):
        kind, sym, add = slots[4*index]
        require(kind == 2 and owner.syms[sym][2] == sec and add-4*index == desired,
                "linker table entry")
    require(len(set(local_offsets)) == len(set(target_offsets)) == 46 and
            sorted(range(46), key=local_offsets.__getitem__) ==
            sorted(range(46), key=target_offsets.__getitem__), "arm order")
    actual = {i.address: i for i in r.decode(body)}
    reference = {i.address: i for i in r.decode(native)}
    rows = []
    for tag, name in enumerate(names_):
        off = arm(actual, local_offsets[tag], tag, len(name), require)
        original = arm(reference, target_offsets[tag], tag, len(name), require)
        kind, sym, add = relocations[off]
        region, idx, pos = q.resolve(obj, sym, objects)
        literal = region.section(idx)[pos:pos+len(name)]
        in_app = p.read(app, ".rodata", r.destination(body, pc, off), len(name))
        addr = r.destination(native, a, original)
        require((kind, add) == (2, -4) and raw[off:off+4] == bytes(4) and
                literal == name.encode() == r.read(addr, len(name)) == in_app, "variant name")
        rows.append(dict(tag=tag, name=name, label=addr, target=a+target_offsets[tag],
                         object_offset=local_offsets[tag]))
    print("consensus error", len(rows), "variant names and lengths", len(raw), "/", len(native))
    return dict(start=a, table=expect, labels=rows, source_length=len(raw), target_length=len(native),
                object_sha256=r.sha(raw), target_sha256=r.sha(native))
