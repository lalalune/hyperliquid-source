# SPDX-License-Identifier: MIT
"""Compare only definitions reached from compiled selector relocations."""

from collections import Counter
import struct

from layout_backend import require
from layout_build import digest, unwind
from layout_refs import elf, paths

# Distinct, already indexed starts in the #115 maintenance and storage path.
OWNERS = {
    0x2D25620, 0x2D46820, 0x5BC2A80, 0x5C98B40, 0x457C3F0, 0x392E540, 0x3907B70,
    0x38F3AD0, 0x1697B60, 0x5C40C00, 0x16955D0, 0x169AE80, 0x1697D00, 0x1697AB0,
}
PADDING = {0x141E3A0, 0x237BED0, 0x5BC24B0, 0x1694AB0}
INTERIOR = {
    (0x1697D00, 14): (20, 0x64F01D8, "10BUILD_MODE"),
    (0x1697D00, 146): (20, 0x64F01D8, "10BUILD_MODE"),
    (0x5C81950, 54): (4, 0x64FFFF8, "8ENV_LOCK"),
}
TLS = {(0x2E05B40, 481): 0, (0x2E05B40, 489): 8, (0x5BC3BF0, 289): 0, (0x5BC3BF0, 297): 8}


def frame(unit, cache):
    key = id(unit[0])
    if key not in cache:
        obj = unwind.Object(unit[0].data)
        places = {}
        for names, sec, off, _ in obj.functions():
            for n in names:
                require(n not in places, "ambiguous frame")
                places[n] = sec, off
        cache[key] = obj, places
    obj, places = cache[key]
    return obj.frame(*places[unit[1]])


def interior(target, graph, unit, field, address, slot):
    addend, expected, token = INTERIOR[slot]
    require(token in field[3] and (field[1], field[2], address) == (2, addend, expected), "global offset")
    base = address - (4 + addend)
    owner, idx, value = elf.data(graph.objects, unit[0], *field[3:])
    sizes = [s[-1] for s, name in zip(owner.symbols, owner.names)
             if name == field[3] and s[3] == idx and s[4] == value]
    if token == "8ENV_LOCK":
        require(base == 0x64FFFF0 and sizes == [12] and owner.secs[idx]["type"] == 8
                and target.section(address)["name"] == ".bss", "environment lock +8")
        return
    require(base == 0x64F01C0 and sizes == [32] and value == 0
            and owner.read(idx) == target.read(base, 32) == bytes(24) + struct.pack("<Q", 3),
            "build mode Once state")
    init, = elf.fields(owner, idx)
    require(init[:3] == (0, 1, 0) and "FnOnce9call_once" in init[3]
            and target.relative[base] == 0x1568DE0, "initializer slot")
    # A real negative. The standalone DB feature uses a smaller initializer.
    fn, = graph.by_name[init[3].removeprefix(".text.")]
    require((len(fn[2]), len(target.body(0x1568DE0))) == (46, 2364), "initializer extent")


def outgoing(target, graph, start, unit):
    raw = target.body(start)
    decoded = elf.base.operands(target.disassemble(start, raw), start, start + len(raw))
    require(list(decoded) == [f[0] for f in unit[3] if f[1] != 23], "external references")
    for field in unit[3]:
        pos, kind, add, name = field[:4]
        require(unit[2][pos:pos + 4] == bytes(4), "unplaced field")
        key = (start, pos)
        if key in TLS:
            value = struct.unpack_from("<i", raw, pos)[0]
            require((kind, add) == (23, TLS[key]) and "LOCAL_PANIC_COUNT" in name
                    and value == elf.PANIC_COUNT + add, "thread-local count")
            yield field, "tls", value, None
            continue
        _, address = decoded[pos]
        require(address == start + pos + 4 + struct.unpack_from("<i", raw, pos)[0], "operand VA")
        if key in INTERIOR:
            interior(target, graph, unit, field, address, key)
            yield field, "inside", address, None
            continue
        require(kind in (2, 4, 9) and add == -4, "external addend")
        if "10BUILD_MODE" in name:
            require((start, pos, address) == (0x1697D00, 127, 0x64F01C0), "build mode base")
        if "8ENV_LOCK" in name:
            require(address == 0x64FFFF0, "environment lock base")
        child = graph.definition(unit, field)
        if child:
            dest = target.relative[address] if kind == 9 else address
            require(dest in target.fdes, "callee start")
            yield field, "code", dest, child
        else:
            yield field, "data" if kind == 2 else "external", address, None


def owners(target, native, graph):
    # Pairs are keyed by source symbol and target address. Two Rust
    # specializations can refer to one folded body. A nonmatching body
    # is a boundary. Never zip its offsets with another instruction stream.
    queue = [(paths.VA, graph.selector)]
    seen, destination, frames, calls = set(), {}, {}, Counter()
    pairs, routes = [], []
    for start, unit in queue:
        name = unit[1]
        key = (start, name)
        if key in seen:
            continue
        seen.add(key)
        require(destination.setdefault(name, start) == start, "inconsistent callee address")
        code, obs = unit[2], target.body(start)
        match = elf.qualifies(code, obs, unit[3])
        why = unwind.cause(frame(unit, frames), native.frame(start)) if match else "code"
        if start in OWNERS:
            require(why == "equal", "ownership path " + hex(start))
        pairs.append((hex(start), name, len(code), len(obs), len(unit[3]),
                      sum(a == b for a, b in zip(code, obs)), digest(code), digest(obs), why))
        if not match:
            continue
        require(why == ("padding" if start in PADDING else "equal"), "frame " + hex(start))
        for field, kind, dest, child in outgoing(target, graph, start, unit):
            pos, typ, add, sym = field[:4]
            routes.append((hex(start), name, pos, typ, add, sym, kind, dest))
            if child is not None:
                calls[start, dest] += 1
                queue.append((dest, child))
    required = {
        (paths.VA, 0x457C3F0): 2, (paths.VA, 0x2D46820): 1,
        (0x2D46820, 0x457C3F0): 1, (0x2D46820, 0x5BC2A80): 2, (0x2D46820, 0x5C98B40): 2,
        (0x457C3F0, 0x392E540): 1, (0x392E540, 0x3907B70): 2,
        (0x392E540, 0x38F3AD0): 1, (0x392E540, 0x1697B60): 1,
        (0x38F3AD0, 0x3907B70): 2, (0x38F3AD0, 0x1697B60): 1,
        (0x1697B60, 0x1697D00): 2, (0x1697B60, 0x169AE80): 2, (0x1697B60, 0x1697AB0): 1,
    }
    require(all(calls[k] == count for k, count in required.items()), "owner edges")
    require(OWNERS <= set(destination.values()), "ownership coverage")
    require(len(pairs) == 129 and len(set(destination.values())) == 123
            and Counter(row[-1] for row in pairs) == {"equal": 103, "padding": 4, "code": 22},
            "reached pairs")
    require(Counter(row[-2] for row in routes) ==
            {"code": 411, "external": 265, "data": 146, "tls": 4, "inside": 3}, "outgoing fields")
    require(len(set((a, n) for a, n, *_ in pairs)) == len(seen), "label collision")
    table = ["node\tsymbol\tobject_bytes\tnode_bytes\tfields\traw_equal_common\tobject_sha256\tnode_sha256\tcomparison"]
    table += ["\t".join(map(str, row)) for row in pairs]
    print("129 pairs at 123 starts, 103 equal outside fields with matching unwind, 4 padding, 22 code")
    print("829 fields, 411 local code references, 14 selected maintenance and storage frames equal")
    return ("\n".join(table) + "\n").encode(), digest(paths.encode(routes))
