"""RE-009. Follow the owned path, the process-local registration and both drop paths."""
import argparse
import json
import re
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, load_image, relative, require, sha, signed

CTOR, INNER, TOKEN, SIMD, DISPLAY = 0x16961b0, 0x1696780, 0x1696730, 0x1696870, 0x1696190
ACQUIRE, RELEASE = 0x1560e30, 0x1570bf0
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df4c0: (0x1680cab, "panic_in_cleanup"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df720: (0x167fa70, "Formatter3pad"),
    0x64e11e0: (ACQUIRE, "Singleton3new"),
    0x64e10a0: (RELEASE, "Singleton$u20$as"),
}
DATA = {0x447e28: b"\x17OwnedDbDir invalid dir \xc0\0", 0x47b3d9: b"heckpoint",
        0x47b3e2: b"OwnedDbDir", 0x4566b0: b"c"*16, 0x452340: b"t"*16}


def check_lifetime(image):
    rel = image.relative()
    for slot, dest in [(0x64e20c0, CTOR), (0x64f01c0, 0x1568de0), (0x64df6e8, 0x141e3a0),
                       (0x64e01f8, 0x5bb59d0), (0x64e0f38, 0x5bb5650), (0x64df9f0, 0x5c87d50)]:
        require(rel[slot] == dest, f"slot {slot:#x}")
    for slot, (dest, _) in GOT.items():
        require(rel[slot] == dest, f"GOT {slot:#x}")
    for slot, location in [(0x6408bd0, ("db/src/owned_db_home.rs", 21, 9)),
                           (0x63fe438, ("base/src/singleton_set.rs", 12, 13)),
                           (0x63fe408, ("base/src/singleton_set.rs", 46, 13))]:
        require(image.location(slot, rel) == location, f"source {slot:#x}")
    for addr, literal in {**DATA, 0x440f12: b"\xc0\x02::\xc0\0",
                          0x43777f: b"\x1bSingleton already created: \xc0\0",
                          0x44f190: b"\x19Singleton never created: \xc0\0"}.items():
        require(at(image, addr, len(literal)) == literal, f"literal {addr:#x}")
    for address, op, dest in [
        (0x1696370, "ff15", 0x64e11e0), (0x16966fd, "e8", INNER),
        (0x169678c, "8b05", 0x64f01d8), (0x1696811, "ff15", 0x64df9f0),
        (0x16967b2, "ff15", 0x64e10a0), (0x169683b, "e8", TOKEN),
        (0x1696737, "ff15", 0x64e10a0),
        (0x1560e54, "f00fb00d", 0x64ffe60), (0x1570c47, "f00fb00d", 0x64ffe60),
        (0x1560ea4, "488d35", 0x440f12), (0x1570c2c, "488d35", 0x440f12),
        (0x1560eb5, "ff15", 0x64df6e8), (0x1570c3d, "ff15", 0x64df6e8),
        (0x1560ebb, "488d3d", 0x64ffe68), (0x1570c51, "488d3d", 0x64ffe68),
        (0x1560ec7, "e8", 0x153a130), (0x1570c60, "e8", 0x153aa70),
        (0x1560f23, "488d3d", 0x43777f), (0x1570cd5, "488d3d", 0x44f190),
        (0x1560f2a, "488d15", 0x63fe438), (0x1570cdc, "488d15", 0x63fe408),
        (0x1560f36, "ff15", 0x64df6b8), (0x1570ce8, "ff15", 0x64df6b8),
    ]:
        require(relative(image, address, bytes.fromhex(op)) == dest, f"edge {address:#x}")
    for address, code in [
        (0x1696365, "ba0a0000004c89f14d89f8"), (0x16967ab, "4c8d7b284c89ff"),
        (0x1560ecc, "84c0753a"), (0x1560f16, "4889e0"),
        (0x1560f83, "4c897b184c8973204c89234c896b084c896310c6432800"),
        (0x1570bf5, "0f1047080f104f180f114c24400f11442450"),
        (0x1570c76, "84c97446"), (0x1570cc0, "84c0742c48895c2420"),
        (0x153a1d9, "85c0742e"), (0x153a213, "b001"), (0x153a277, "31c0"),
        (0x153ab92, "b001eb0531c0c331c0"),
    ]:
        require(at(image, address, len(code)//2) == bytes.fromhex(code), f"decision {address:#x}")


def comparison(image, deps):
    objects = []
    for path in sorted(deps.glob("dir_lifetime-*.dir_lifetime*.o")):
        data = path.read_bytes()
        if data.startswith(b"\x7fELF"):
            objects.append(Object(data))

    def find(fragment):
        (pair,) = [(obj, sec) for obj in objects for sec, (sym, _, _) in obj.functions.items()
                   if fragment in sym]
        return pair

    ctor, root = find("OwnedDbDir3new")
    acquire, acquire_sec = find("Singleton3new")
    release, release_sec = find("Singleton$u20$as")
    queue = {CTOR: (ctor, root), ACQUIRE: (acquire, acquire_sec), RELEASE: (release, release_sec)}
    for start, obj, sec, fragment in [(0x153a130, acquire, acquire_sec, "6insert"),
                                      (0x153aa70, release, release_sec, "6remove")]:
        (key,) = [k for _, _, _, (label, k, _) in obj.edges(sec) if "BTreeMap" in label and fragment in label]
        queue[start] = obj, key
    rows = []
    bodies = bytearray()
    while queue:
        va = next(iter(queue))
        obj, sec = queue.pop(va)
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        if va in (CTOR, DISPLAY, TOKEN, SIMD):
            require(result and result["relocation_qualified"], f"code {va:#x}")
        bindings = []
        for off, kind, add, (label, key, pos) in obj.edges(sec):
            edge = dict(offset=off, symbol=re.sub(r"\.llvm\.\d+$", "", label))
            bindings.append(edge)
            if va == INNER and "drop_in_place" in label and "Singleton" in label:
                queue[TOKEN] = obj, key
            if not result or not result["relocation_qualified"]:
                continue
            require(kind in (2, 4, 9) and (add == -4 or (va, off, add) == (CTOR, 0xcb, -3)), "mask")
            dest = va + off + 4 + signed(target, off)
            edge["destination"] = hex(dest)
            if kind == 9:
                callee, fragment = GOT[dest]
                require(fragment in label, f"callee {label}")
                edge["resolved"] = hex(callee)
            elif dest in (SIMD, DISPLAY, INNER):
                require({SIMD: "simd_contains", DISPLAY: "Display", INNER: "ArcInner"}[dest] in label,
                        "direct function")
                queue[dest] = obj, key
            elif dest == 0x63f0a50:
                require(label == "_Unwind_Resume", "resume")
            elif dest == 0x6408bd0:
                require(len(obj.data[key]) == 24, "panic descriptor")
                edge["source_descriptor_hex"] = obj.data[key].hex()
            else:
                literal = DATA[dest]
                require(obj.data[key][pos+add+4:].startswith(literal), f"source literal {dest:#x}")
                edge["literal_hex"] = literal.hex()
        rows.append(dict(start=va, end=end, symbol=name, source_size=len(code),
                         source_body_sha256=sha(code), target_body_sha256=sha(target),
                         source_offset=len(bodies), target_hex=target.hex(),
                         relocations=masks, bindings=bindings, comparison=result))
        bodies.extend(code)
    require({row["start"] for row in rows} == {CTOR, TOKEN, DISPLAY, INNER, SIMD, ACQUIRE, RELEASE,
                                              0x153a130, 0x153aa70}, "call graph")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x1696870}
    windows = [dict(start=r["start"], end=r["end"]) for r in rows
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, records=rows, windows=windows), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    check_lifetime(image)
    report, bodies = comparison(image, args.deps)
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
        if result and result["relocation_qualified"]:
            offset = row["source_offset"]
            code = bytearray.fromhex(bodies)[offset:offset+row["source_size"]]
            code[0] ^= 1
            require(not compare(code, bytes.fromhex(row["target_hex"]), row["relocations"])["relocation_qualified"],
                    "accepted changed opcode")
    original = image.blob
    image.blob = bytearray(original)
    for addr in [0x1560ece, 0x1570c78, 0x1560ec8, 0x1570c61, 0x16967ae, 0x440f14,
                 0x1560f99, 0x1570bfc, 0x153a214, 0x153ab93, 0x1696372, 0x16967b4]:
        image.blob[image.offset(addr)] ^= 1
        try:
            check_lifetime(image)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted mutation {addr:#x}")
        image.blob[image.offset(addr)] ^= 1
    image.blob = original
    for name, value in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(value)
        require((HERE / name).read_text() == value, name)
    print(SHA256, "rejected 12 changes to lifetime decisions and all matched entry mutations")


if __name__ == "__main__":
    main()
