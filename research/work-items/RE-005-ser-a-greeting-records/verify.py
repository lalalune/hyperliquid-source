"""Static #115 record writer comparison and independent offline ThinLTO rebuild."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/work-items").is_dir())
PACKET = "research/work-items/RE-005-ser-a-greeting-records"
V = runpy.run_path(str(ROOT / "research/work-items/RE-005-ser-a-deque-size/verify.py"))
U, bp, check, dest = V["UNWIND"], V["bp"], V["check"], V["dest"]
START, VAR, RESERVE = 0x2a01300, 0x2935e30, 0x231e050
GROW, ERROR, COPY = 0x231dc90, 0x141e264, 0x64df508
SIZES = {START: 597, VAR: 680, RESERVE: 142}
ID = "node115-serialization-a-greeting-records-2a01300"
SHARD = "research/byte-windows/serialization-a-greeting-records.json"
# ELF destinations for verification only. The comparison never writes operands.
EDGES = {
    START: [(i, 9 if a == COPY else 4, a) for i, a in
            [(45, VAR), (82, VAR), (141, COPY), (174, VAR), (211, VAR), (274, COPY),
             (307, VAR), (340, VAR), (402, COPY), (506, RESERVE), (545, RESERVE), (584, RESERVE)]],
    VAR: [(i, 4, RESERVE) for i in [310, 366, 422, 482, 538, 598, 654]],
    RESERVE: [(19, 9, 0x64df498), (96, 4, GROW), (138, 9, 0x64df498)],
}
LIMITS = {
    GROW: (233, [(111, 0x64df580, 0x635a790, "_rjem_rallocx"),
                 (125, 0x64df588, 0x635a7a0, "_rjem_realloc"),
                 (168, 0x64df590, 0x63577f0, "_rjem_mallocx"),
                 (179, 0x64df480, 0x6355830, "_rjem_malloc")]),
    ERROR: (21, [(11, 0x64df6b0, 0x141e280, "17capacity_overflow"),
                (17, 0x64df490, 0x141e251, "18handle_alloc_error")]),
}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def memcpy_slot(path):
    lines = subprocess.check_output(["readelf", "-rW", path], text=True).splitlines()
    slot, = [int(s[0], 16) for line in lines if len(s := line.split()) == 7 and
             s[2] == "R_X86_64_GLOB_DAT" and s[4:] == ["memcpy@GLIBC_2.14", "+", "0"]]
    return slot


def linked(path, symbols):
    elf = U["Object"](path.read_bytes())
    sections = {elf.section_name(i): i for i in range(len(elf.sh))}
    relative = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.section(sections[".rela.dyn"])) if k == 8}
    funcs = {name: (idx, va, size) for name, kind, idx, va, size in elf.syms if kind == 2 and idx}
    copy = memcpy_slot(path)

    def body(key, n):
        idx, va, size = funcs[symbols[key]]
        check(size == n, "linked extent")
        s = elf.sh[idx]
        start = s[4] + va - s[3]
        return va, elf.data[start:start+size]

    for key, n in SIZES.items():
        va, code = body(key, n)
        for off, kind, target in EDGES[key]:
            ref = dest(code, va, off)
            if kind == 4:
                check(ref == funcs[symbols[target]][1], "linked call")
            elif target == COPY:
                check(ref == copy, "linked memcpy")
            else:
                check(relative[ref] == funcs[symbols[ERROR]][1], "linked error slot")
    helpers = {}
    for key, (n, edges) in LIMITS.items():
        va, code = body(key, n)
        for off, _, _, suffix in edges:
            name, = [name for name in funcs if name.endswith(suffix)]
            check(relative[dest(code, va, off)] == funcs[name][1], "linked allocation binding")
        helpers[hex(key)] = code.hex()
    return helpers


def extract(release):
    files = sorted((release / "deps").glob("probe-*.probe.*.rcgu.o"))
    funcs = U["obj_functions"](files)
    def one(pattern):
        result, = [f for f in funcs if pattern in f[2]]
        return result

    selected = {START: one("triple"), VAR: one("18varint_u64_ordered"),
                RESERVE: one("21do_reserve_and_handle")}
    symbols = {k: v[2] for k, v in selected.items()}
    bodies, rows = bytearray(), []
    for va, (obj, idx, name) in selected.items():
        code = obj.section(idx)
        rel = []
        for off, kind, add, sym in obj.rel[idx]:
            symbol = obj.syms[sym][0] or obj.section_name(obj.syms[sym][2])
            rel.append(dict(offset=off, kind=kind, addend=add, symbol=symbol))
        rows.append(dict(start=va, end=va+len(code), function=name, source_offset=len(bodies),
                         bytes=len(code), source_body_sha256=bp.digest(code), relocations=rel,
                         unwind=U["extract_frame"](obj, idx)))
        bodies.extend(code)
    error, grow, again = [r["symbol"] for r in rows[-1]["relocations"]]
    check(error == again and error.endswith("12handle_error") and "11finish_grow" in grow, "reserve helpers")
    symbols.update({ERROR: error, GROW: grow})
    obj, idx, _ = one("looped")
    negative = obj.section(idx)
    return dict(records=rows, compiler=V["RUSTC"], target=V["SHA"],
                helpers=linked(release/"probe", symbols),
                loop_control=dict(size=len(negative), sha256=bp.digest(negative))), bytes(bodies)


def build():
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == V["RUSTC"], "compiler")
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe",
                        "--target-dir", out, "--", "-Csave-temps", "-Csymbol-mangling-version=v0"],
                       cwd=HERE / "harness", check=True)
        return extract(Path(out) / "release")


def compare(data, bodies, tgt, image):
    check(data["compiler"] == V["RUSTC"] and data["target"] == V["SHA"], "build identity")
    check(data["loop_control"]["size"] == 581, "loop control")
    check(memcpy_slot(ROOT/"artifacts/node/115/hl-node") == COPY, "memcpy import")
    check(tgt.fdes[0x2cd6de0]["range"] == 1305, "greeting extent")
    parent = tgt.body(0x2cd6de0, 1305)
    check(parent[0x396] == 0xe8 and dest(parent, 0x2cd6de0, 0x397) == START, "greeting caller")
    rows = data["records"]
    check([r["start"] for r in rows] == list(SIZES) and len(bodies) == sum(SIZES.values()), "function set")
    symbols = {r["start"]: r["function"] for r in rows}
    check(symbols[START] == "triple" and symbols[VAR].endswith("18varint_u64_ordered")
          and "21do_reserve_and_handle" in symbols[RESERVE], "function roles")
    pos = 0
    for row in rows:
        va = row["start"]
        n = SIZES[va]
        check((row["source_offset"], row["bytes"], row["end"]) == (pos, n, va+n), "extent")
        src, code = bodies[pos:pos+n], tgt.body(va, n)
        pos += n
        check(bp.digest(src) == row["source_body_sha256"], "compiled digest")
        frame = row["unwind"]
        actual = U["target_record"](tgt, va)
        check(tgt.table[va] == tgt.fdes[va]["fde"] and n == frame["fde_range"] == actual["range"]
              and frame["aug"] == actual["aug"] == "zR" and frame["lsda"] is None
              and bytes.fromhex(frame["cie"]) == actual["cie"]
              and U["linked_program"](frame) == actual["program"], "unwind")
        rel = row["relocations"]
        check(len(rel) == len(EDGES[va]), "edge count")
        row["bindings"] = []
        for r, (off, kind, expected) in zip(rel, EDGES[va]):
            check((r["offset"], r["kind"], r["addend"]) == (off, kind, -4)
                  and src[off:off+4] == bytes(4), "unplaced relocation")
            check(dest(code, va, off) == expected, "different destination")
            check(code[off-1] == 0xe8 if kind == 4 else code[off-2:off] == b"\xff\x15", "opcode")
            symbol = r["symbol"]
            item = dict(offset=off, destination=hex(expected))
            if expected in (RESERVE, VAR):
                check(symbol.removeprefix(".text.") == symbols[expected], "callee")
            elif expected == COPY:
                check(symbol == "memcpy", "copy symbol")
                item["import"] = "memcpy@GLIBC_2.14"
            elif expected == GROW:
                check("11finish_grow" in symbol, "grow helper")
            else:
                check(symbol.endswith("12handle_error") and image.relative[expected] == ERROR, "error slot")
                item["pointee"] = hex(ERROR)
            row["bindings"].append(item)
        row["target_body_sha256"] = bp.digest(code)
        row["comparison"] = bp.compare(src, code, rel)
        check(row["comparison"]["relocation_qualified"], "body mismatch")
    data["boundary"] = {}
    for key, (n, edges) in LIMITS.items():
        local = bytes.fromhex(data["helpers"][hex(key)])
        code = tgt.body(key, n)
        check(len(local) == n == tgt.fdes[key]["range"], "allocation extent")
        start, bindings = 0, []
        for off, slot, va, role in edges:
            check(local[start:off] == code[start:off] and code[off-2:off] == b"\xff\x15"
                  and dest(code, key, off) == slot and image.relative[slot] == va, "allocation edge")
            bindings.append(dict(offset=off, got=hex(slot), destination=hex(va), role=role))
            start = off + 4
        check(local[start:] == code[start:], "allocation tail")
        data["boundary"][hex(key)] = bindings
    return data


def window(row):
    return dict(id=ID, target="node115", component="serialization",
                label="ABCI greeting fixed triple of two lengths and 2048-byte fields (0x2a01300)",
                start=START, end=START+597, target_body_sha256=row["target_body_sha256"],
                source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=0, length=597,
                            body_sha256=row["source_body_sha256"]),
                source_kind="independently authored Rust model of the greeting record wire codec",
                boundary_basis="Complete #115 FDE, rustc 1.95.0 ThinLTO, nine direct calls and three memcpy calls",
                evidence=PACKET+"/records.json",
                relocations=dict(path=PACKET+"/records.json", pointer=["records", 0, "relocations"]))


def verify(saved, bodies, tgt, image, rebuilt=None):
    if rebuilt is not None:
        data, compiled = rebuilt
        check(compiled == bodies, "recompiled sections")
    else:
        data = json.loads(json.dumps(saved))
    check(compare(data, bodies, tgt, image) == saved, "metadata")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE/"records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    verify(saved, (HERE/"bodies.bin").read_bytes(), *V["target"](), build() if args.rebuild else None)
    print(V["RUSTC"], "ThinLTO", V["SHA"])
    print("0x2cd7176 calls 0x2a01300")
    for row in saved["records"]:
        m = row["comparison"]
        print(hex(row["start"]), row["bytes"], "bytes, raw", m["raw_equal_bytes"],
              "non-relocation", m["equal_non_relocation_bytes"], "CIE and CFA verified")
        for edge in row["bindings"]:
            print("  ", edge)
    print("Allocation boundary", saved["boundary"])
    print("Rejected loop control", saved["loop_control"])
    print("Only the greeting triple is registered. No placement, helper credit or gate change.")


if __name__ == "__main__":
    main()
