"""RE-009: six #115 db_hub.rs:51 route constructors against one Rust generic.

Default mode is offline: it replays records.json and rebuilt.hex against the
authenticated ELF. Pass a ThinLTO deps directory to re-extract the objects.
"""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
for peer in ("RE-009-node115-db-router-construction", "RE-009-node115-db-shard-guards"):
    sys.path.insert(0, str(HERE.parent / peer))
from verify import (Object, ROUTERS, SHA256, at, compare, import_name,
                    load_image, require, sha, signed)
from verify_routes import OPERANDS, STRIDES, TABLES, TREES, operands, validate

SIZE = 1056
# Operand offset -> (relocation type, addend, fragment of the Rust symbol). The
# destination of each one is checked separately by verify_routes.operands.
BUILD, ONCE, CONFIG = "BUILD_MODE", "Once4call", "STATIC_CONFIG"
BINDINGS = {
    0x32: (2, 20, BUILD), 0x79: (2, 20, BUILD), 0x84: (2, -4, BUILD), 0xa0: (2, 20, BUILD),
    0xa7: (2, -4, "anon."), 0xae: (2, -4, "anon."), 0xbe: (9, -4, ONCE),
    0xdc: (2, -4, "switch.table"), 0xeb: (9, -4, "_rjem_malloc"), 0x1b7: (9, -4, CONFIG),
    0x216: (2, -4, "DbKind"), 0x225: (2, -4, "anon."), 0x238: (9, -4, "format_inner"),
    0x255: (9, -4, "Writer5daily"), 0x268: (9, -4, "Writer6hourly"), 0x288: (9, -4, "memcpy"),
    0x29b: (9, -4, "_rjem_sdallocx"), 0x2e2: (9, -4, "memcpy"), 0x2fd: (2, 20, BUILD),
    0x32f: (2, -4, "anon."), 0x336: (2, -4, "anon."), 0x346: (9, -4, ONCE),
    0x352: (2, -4, BUILD), 0x36e: (2, 20, BUILD), 0x375: (2, -4, "anon."),
    0x37c: (2, -4, "anon."), 0x38c: (9, -4, ONCE), 0x398: (2, -4, "anon."),
    0x39f: (2, -4, "anon."), 0x3aa: (9, -4, "expect_failed"), 0x3bc: (9, -4, "handle_error"),
    0x3d9: (9, -4, "_rjem_sdallocx"), 0x3e3: (4, -4, "Table"), 0x3fd: (9, -4, "_rjem_sdallocx"),
    0x40e: (4, -4, "BTreeMap"), 0x416: (4, -4, "_Unwind_Resume"),
    0x41c: (9, -4, "panic_in_cleanup"),
}
# GOT slots whose value is a relative relocation, with the #115 callee.
CALLEES = {
    0x64df9f0: 0x5c87d50, 0x64df480: 0x6355830, 0x64e0918: 0x64f06c0, 0x64df6e8: 0x141e3a0,
    0x64e0f98: 0x1546700, 0x64e0fa0: 0x1546000, 0x64df4a0: 0x635de30, 0x64df770: 0x1680bd0,
    0x64df498: 0x141e264, 0x64df4c0: 0x1680cab,
}


def leaf_layout(code):
    """Leaf allocation size and entry stride read from a tree destructor."""
    leaf, count = signed(code, 0x2c), signed(code, 0x5c)
    require(not (count-10) % 11 and (count+2+7) & ~7 == leaf, "B-tree metadata")
    return leaf, (count-10)//11


def check_target(image):
    rel = image.relative()
    for _ in validate(image):
        pass
    for slot, callee in CALLEES.items():
        require(rel[slot] == callee, f"GOT {slot:#x}")
    require(import_name(image, 0x64df508) == "memcpy", "memcpy import")
    require(set(BINDINGS) == set(OPERANDS), "operand coverage")
    for i, va in enumerate(ROUTERS):
        require(image.exact_fde(va)[1] == va+SIZE, "router FDE")
        require(leaf_layout(at(image, TREES[i], 849))[1] == STRIDES[i], "tree stride")


def check_row(image, row, body):
    """One complete FUNC/FDE pair. Raises unless only checked operands differ."""
    i = ROUTERS.index(row["start"])
    va = ROUTERS[i]
    target = at(image, va, SIZE)
    require(row["end"] == va+SIZE == image.exact_fde(va)[1], "extent")
    require(len(body) == SIZE and sha(body) == row["source_body_sha256"], "source body")
    require(sha(target) == row["target_body_sha256"], "target body")
    require([(r["offset"], r["kind"], r["addend"]) for r in row["relocations"]] ==
            [(off, *BINDINGS[off][:2]) for off in sorted(BINDINGS)], "relocation records")
    require([r["offset"] for r in row["bindings"]] == sorted(BINDINGS), "binding records")
    edges = operands(i, target)
    for edge in row["bindings"]:
        off = edge["offset"]
        require(BINDINGS[off][2] in edge["symbol"], f"symbol at {off:#x}")
        require(edge["destination"] == edges[hex(off)], f"destination at {off:#x}")
    require(row["entry_stride"] == STRIDES[i], "instantiation")
    result = compare(body, target, row["relocations"])
    require(result["relocation_qualified"] and not result["non_relocation_difference_offsets"],
            f"code at {va:#x}")
    require(result == row["comparison"], "comparison record")
    return result


def check_tables(image, obj, sec, exports):
    """Follow the source data operands that the target verifier reads by address."""
    def read(ref, size, add=0):
        label, key, pos = ref
        owner = obj
        if not key:
            owner, key, pos = exports[label]
        return owner.data[key][pos+add:pos+add+size]

    edges = {off: ref for off, _, _, ref in obj.edges(sec)}
    _, table, start = edges[0xdc]
    slots = list(obj.edges(table))
    require(not start and [s[0] for s in slots] == [8*i for i in range(29)], "prefix table")
    for base in (0x6479df0, 0x64b1038):
        for off, kind, add, ref in slots:
            require(kind == 1 and read(ref, 2, add) == at(image, image.relative()[base+off], 2),
                    "prefix literal")
    require(read(edges[0x225], 7) == at(image, 0x431b95, 7) == b"\x04dhs/\xc0\0", "name template")
    require(read(edges[0x398], 22) == b"no entry found for key", "index panic")


def extract(image, deps):
    found, exports, objects = {}, {}, []
    for path in sorted(deps.glob("shard_router-*.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        objects.append(obj)
        for label, sec, pos in obj.labels:
            if sec and label != sec:
                exports[label] = obj, sec, pos
    for obj in objects:
        for sec, (name, code, rels) in obj.functions.items():
            if "5route17h" not in name:
                continue
            check_tables(image, obj, sec, exports)
            (tree,) = [ref for off, _, _, ref in obj.edges(sec) if off == 0x40e]
            owner, key, pos = (obj, *tree[1:]) if tree[1] else exports[tree[0]]
            require(not pos, "tree destructor entry")
            stride = leaf_layout(owner.functions[key][1])[1]
            require(stride not in found, "duplicate instantiation")
            found[stride] = name, code, rels, {o: r[0] for o, _, _, r in obj.edges(sec)}
    require(set(found) == set(STRIDES), "instantiations")
    bodies = b"".join(found[s][1] for s in sorted(found))
    rows = []
    for i, va in enumerate(ROUTERS):
        name, code, rels, labels = found[STRIDES[i]]
        target = at(image, va, SIZE)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        require(len(code) == SIZE, f"source extent {len(code)}")
        edges = operands(i, target)
        rows.append(dict(
            start=va, end=va+SIZE, symbol=name, entry_stride=STRIDES[i],
            source_offset=SIZE*sorted(found).index(STRIDES[i]), source_size=len(code),
            source_body_sha256=sha(code), target_body_sha256=sha(target), relocations=masks,
            bindings=[dict(offset=o, symbol=labels[o] or "section", destination=edges[hex(o)])
                      for o in sorted(labels)],
            comparison=compare(code, target, masks)))
    return dict(schema_version=1, target_sha256=SHA256, records=rows,
                windows=[dict(start=r["start"], end=r["end"]) for r in rows]), bodies.hex()+"\n"


def controls(image, row, body):
    """Each corruption must be rejected. Returns the number of rejections."""
    def rejected(candidate, changed=None):
        altered = dict(row, **(changed or {}))
        altered["source_body_sha256"] = sha(candidate)
        try:
            check_row(image, altered, candidate)
        except ValueError:
            return True
        return False

    masked = {off+i for off in BINDINGS for i in range(4)}
    count = 0
    for pos in range(SIZE):
        if pos not in masked:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(rejected(bytes(bad)), f"accepted byte {pos:#x}")
            count += 1
    require(rejected(body[:-1]) and rejected(body+b"\xcc"), "accepted extent change")
    short = row["relocations"][:-1]
    extra = row["relocations"] + [dict(offset=0x25, kind=2, addend=-4)]
    require(rejected(body, dict(relocations=short)) and rejected(body, dict(relocations=extra)),
            "accepted mask change")
    swapped = [dict(b) for b in row["bindings"]]
    a, b = [next(x for x in swapped if x["offset"] == o) for o in (0x255, 0x268)]
    a["symbol"], b["symbol"] = b["symbol"], a["symbol"]
    require(rejected(body, dict(bindings=swapped)), "accepted exchanged writers")
    require(rejected(body, dict(entry_stride=row["entry_stride"]+4)), "accepted tree width")
    return count + 6


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path, nargs="?")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    check_target(image)
    if args.deps:
        report, bodies = extract(image, args.deps)
        for name, text in (("records.json", json.dumps(report, indent=1)+"\n"), ("rebuilt.hex", bodies)):
            if args.write:
                (HERE / name).write_text(text)
            require((HERE / name).read_text() == text, f"{name} differs from this build")
        print("records and bodies reproduced from", len({r["symbol"] for r in report["records"]}), "Rust functions")
    report = json.loads((HERE / "records.json").read_text())
    data = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    require(report["target_sha256"] == SHA256 and len(data) == 4*SIZE, "header")
    require([r["start"] for r in report["records"]] == list(ROUTERS), "router order")
    rejected = raw = 0
    for row in report["records"]:
        body = data[row["source_offset"]:row["source_offset"]+SIZE]
        result = check_row(image, row, body)
        raw += result["raw_equal_bytes"]
        rejected += controls(image, row, body)
        print(f"{row['start']:#x} {SIZE}/{SIZE} raw {result['raw_equal_bytes']} "
              f"tree entry {row['entry_stride']} non-relocation differences 0")
    print(f"6/6 routers, {6*SIZE} bytes, {raw} raw equal, {rejected} corruptions rejected")


if __name__ == "__main__":
    main()
