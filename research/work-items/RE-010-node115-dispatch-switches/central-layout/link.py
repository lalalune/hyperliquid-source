"""Static layout experiment. Link only Rust object sections at recorded VAs."""
from pathlib import Path
import json
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as v
from verify import require, digest

BASE, TABLE, SIZE = v.SWITCHES["central"]
SLOTS = {0x64e1028: 0x1562120, 0x64df4c0: 0x1680cab}


def layout():
    router = (v.ROOT / "src/action-dispatch/src/router.rs").read_text()
    entries = re.findall(r'RouterArm \{ index: (\d+), canonical_tag: \w+, handler_va: (0x\w+)', router)
    require([int(i) for i, _ in entries] == list(range(92)), "arm indices")
    bindings = {name: int(addr, 16) for name, (_, addr) in zip(v.variants(), entries)}
    require(len(set(bindings.values())) == 92, "aliased handler")
    return dict(bindings, feature=0x64e1028, clock=0x5c842e0, elapsed=0x5c84210,
                jump_table=TABLE, release=0x2c820a0, _Unwind_Resume=0x63f0a50,
                panic_in_cleanup=0x64df4c0)


def link(obj, bindings):
    symbol, body, _, refs = obj.function("central")
    text = bytearray(body)
    table = bytearray(obj.data[".rodata." + symbol])
    require(len(refs) == 100 and {r["method"] for r in refs} == bindings.keys(), "bindings")
    for ref in refs:
        off = ref["offset"]
        dest = bindings[ref["method"]]
        kind = 9 if dest in SLOTS else 2 if dest == TABLE else 4
        require(ref["kind"] == kind, "relocation class")
        struct.pack_into("<i", text, off, dest + ref["addend"] - (BASE + off))
    for off, _, _, addend in obj.relocations(".rodata." + symbol):
        struct.pack_into("<i", table, off, BASE + addend - (TABLE + off))
    return bytes(text), bytes(table)


def main():
    bindings = layout()
    obj = v.Object(v.compile_roots())
    linked = link(obj, bindings)
    require(linked == link(v.Object(v.compile_roots()), bindings), "build drift")
    node = v.read_target(v.NODE.read_bytes())
    require(node.exact_fde(BASE) == (BASE, BASE + SIZE), "extent")
    for addr in bindings.values():
        if addr not in (TABLE, *SLOTS, bindings["_Unwind_Resume"]):
            node.exact_fde(addr)
    slots = [(s, k, a, i) for s, k, a, i in node.relocations() if s in SLOTS]
    require(sorted(slots) == sorted((s, 8, a, 0) for s, a in SLOTS.items()), "GOT")
    for addr in SLOTS.values():
        node.exact_fde(addr)
    text, table = linked
    before = obj.function("central")[1]
    print("node115", v.SHA, "flags", v.FLAGS, "GOT", slots)
    targets = {}
    for addr, size, data in [(BASE, SIZE, text), (TABLE, 368, table)]:
        off = node.offset(addr)
        target = node.blob[off:off + size]
        targets[addr] = target
        if addr == BASE:
            print("object equal bytes", sum(x == y for x, y in zip(before, target)), digest(before))
        require(target == data, "raw comparison failed")
        print(hex(addr), "file", hex(off), "equal bytes", size, digest(data))
    require(link(obj, dict(bindings, noop=bindings["cancel"]))[0] != targets[BASE], "wrong arm")
    require(link(obj, dict(bindings, feature=bindings["panic_in_cleanup"]))[0] != targets[BASE], "wrong GOT")
    altered = bytearray(table)
    altered[364] ^= 1
    require(bytes(altered) != targets[TABLE], "last cell")
    print("two builds equal, wrong handler, wrong GOT and corrupt last cell detected")
    files = {"central.hex": text.hex(), "table.hex": table.hex(),
             "bindings.json": json.dumps(bindings, indent=2, sort_keys=True)}
    for name, content in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(content + "\n")
        require(path.read_text() == content + "\n", name)


if __name__ == "__main__":
    main()
