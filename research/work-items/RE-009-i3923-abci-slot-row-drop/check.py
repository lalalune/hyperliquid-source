"""Follow linked ABCI prefix removal through ordinary Vec and tuple drop glue."""
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ARC = HERE.parent / "RE-009-i3923-abci-lthash-arc-link"
sys.path.insert(0, str(ARC))
import landing
import revm
import joined
from revm import SHA, h, u, require, sha

ROOT, SCAN, DECODE = 0x3c27d10, 0x3d4a1f0, 0x3d48180
FIRST, SECOND, LOOP, ROW = 0x3cfb490, 0x3d55e60, 0x3da4c20, 0x3d87230
ERROR, ITER, BATCH = 0x3d57b50, 0x3d55df0, 0x3d4c440
EDGES = {
    ROOT: {0x24: SCAN, 0x1da: BATCH, 0x200: FIRST},
    SCAN: {0x247: DECODE, 0x3c7: ERROR, 0x3df: ITER, 0x3ee: SECOND, 0x3fb: ITER, 0x414: SECOND},
    FIRST: {8: LOOP}, SECOND: {8: LOOP}, LOOP: {0x8d: ROW},
}
CLEANUP = {FIRST: 4, SECOND: 4, LOOP: 4, ROW: 1, ERROR: 1}


def ref(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


KEY, PARTS = 0x3d47d20, 0x3d54580
CONSUME, WRITE = 0x3d56240, 0x3d5eba0
BATCH_EDGES = {
    KEY: {257: 0x3d9e820, 355: PARTS},
    BATCH: {0x124: 0x3d47d20, 0x151: 0x3d9e820, 0x1b4: CONSUME, 0x1d4: WRITE,
            0x226: 0x3d54580, 0x23e: CONSUME},
    CONSUME: {0x114: ERROR},
}
DB = {"rocksdb_iter_destroy": (0x64e50a8, 0x5d347e0),
      "rocksdb_readoptions_destroy": (0x64e5b88, 0x5d34d20),
      "malloc": (0x64df480, 0x6355830),
      "rocksdb_writebatch_create": (0x64e7390, 0x5d34a00),
      "rocksdb_writebatch_delete": (0x64e96b0, 0x5d34ac0),
      "rocksdb_writebatch_count": (0x64e96b8, 0x5d34a40),
      "rocksdb_writebatch_destroy": (0x64e6f80, 0x5d3a910)}


def compare(folder, node, target, combined=False):
    if combined:
        prior = json.loads((ARC/"joined.json").read_bytes())
        context = json.loads((ARC/"rows.json").read_bytes())
        require(prior["target"] == context["target"] == SHA, "witness version")
    graph = EDGES | BATCH_EDGES if combined else EDGES
    place = CLEANUP | {BATCH: 17, CONSUME: 6, WRITE: 18, KEY: 14, PARTS: 2, ITER: 4,
                       ROOT: 9, SCAN: 30, DECODE: 15, 0x3d9e820: 9} if combined else CLEANUP
    row_source = "entry.rs" if combined else "rows.rs"
    build = json.loads((folder/"build.json").read_bytes())
    for name, digest in build["inputs"].items():
        require(sha((folder/name).read_bytes()) == digest, "source drift")
    require((folder/"rows.rs").read_bytes() == (HERE/row_source).read_bytes(), "row source")
    linked = (folder/"linked").read_bytes()
    elf = ELFFile(io.BytesIO(linked))
    symbols = elf.get_section_by_name(".symtab")
    dyn = elf.get_section_by_name(".dynsym")
    slots = {}
    for sec in (".rela.dyn", ".rela.plt"):
        for r in elf.get_section_by_name(sec).iter_relocations():
            if r["r_info_type"] in (6, 7) and not r["r_addend"]:
                slots[r["r_offset"]] = dyn.get_symbol(r["r_info_sym"]).name
            if r["r_info_type"] == 8:
                slots[r["r_offset"]] = r["r_addend"]

    def read(at, size):
        sec, = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_addr"] <= at
                and at+size <= s["sh_addr"] + s["sh_size"]]
        off = at-sec["sh_addr"]
        return sec.data()[off:off+size]

    objects = [*sorted(folder.glob("linked.linked*.rcgu.o")), *sorted(folder.glob("linked.rows18*.rcgu.o"))]
    funcs = h.functions(objects, "", strict=False)
    text = elf.get_section_by_name(".text")
    base = text["sh_addr"]
    root, = symbols.get_symbol_by_name("remove_batch")
    todo = [(ROOT, root["st_value"], root.name)]
    seen, rows, failed, edges = {}, {}, [], []
    while todo:
        va, addr, name = todo.pop(0)
        # The joined scanner and iterator resolve the same native error
        # drop to different probe symbols. Keep both comparisons explicit.
        key = "iterator_error" if combined and va == ERROR and "7release17h" in name else hex(va)
        if combined and va == PARTS and "67drop_in_place" in name:
            key = "key_parts"
        primary = key == hex(va)
        if primary and va in seen:
            require(seen[va] == (addr, name), "inconsistent reference")
            continue
        if primary:
            seen[va] = (addr, name)
        sym, = [s for s in symbols.get_symbol_by_name(name) if s["st_value"] == addr]
        size = sym["st_size"]
        require(sym["st_info"]["type"] == "STT_FUNC" and 0 <= addr-base <= text.data_size-size, "symbol")
        code = text.data()[addr-base:addr-base+size]
        fn, = [f for f in funcs if f.name == name and len(f.body) == size and
               h.byte_progress.compare(f.body, code, f.relocations)["relocation_qualified"]]
        native = target.body(va)
        require(node.body(va) == native and target.fdes[va]["end"] == va+len(native), "FDE")
        if (not combined and va == BATCH) or (combined and va == WRITE and size != len(native)):
            expected = (368, 365) if combined else (585, 601)
            require((size, len(native)) == expected, "review unequal callee")
            failed.append(dict(va=va, linked=addr, symbol=name, object_hex=fn.body.hex(), fields=fn.relocations,
                               linked_hex=code.hex(), target_hex=native.hex(), target_fde=target.fdes[va]))
            continue
        row = h.match(node, va, fn)
        require(row and row["consistent"] and row["comparison"]["relocation_qualified"], hex(va))
        row.update(linked_va=addr, object_hex=fn.body.hex(), linked_hex=code.hex(), target_hex=native.hex())
        if target.fdes[va]["lsda"] is not None:
            obj = ELFFile(io.BytesIO(fn.obj.data))
            ls = obj.get_section_by_name(".gcc_except_table."+name).data()
            row["lsda_hex"] = ls.hex()
            require(target.read(target.fdes[va]["lsda"]+1, len(ls)) != ls, "LSDA shift")
        rows[key] = row
        placed = bytearray(fn.body)
        for field, binding in zip(fn.fields, row["bindings"], strict=True):
            off, label, kind = binding["offset"], binding["symbol"], binding["kind"]
            require(field["offset"] == off and field["addend"] == -4 and
                    fn.body[off:off+4] == bytes(4), "nonstandard RELA")
            src = ref(code, addr, off)
            if off in graph.get(va, {}):
                dst = graph[va][off]
                require(kind == 4 and code[off-1] == 0xe8 and ref(native, va, off) == dst, "edge")
                todo.append((dst, src, label.removeprefix(".text.")))
                edges.append([va, off, dst, addr, src])
            elif combined and va in (ROOT, SCAN, DECODE, 0x3d9e820) and label != "_Unwind_Resume":
                # Independent earlier Rust build using the same native FDE.
                witness = context["rows"][hex(va)]
                require(witness["target_body_sha256"] == sha(native), "witness FDE")
                peer, = [b for b in witness["bindings"] if b["offset"] == off]
                dst = int(peer.get("slot", peer["node"]), 16)
                require(peer["kind"] == kind, "context field")
                if va == ROOT and off == 89:
                    row["dispatch"] = joined.dispatch(target, elf, row)
                elif (va, off) in ((SCAN, 935), (0x3d9e820, 348)):
                    suffix = b"/src/db_iterator.rs" if va == SCAN else b"/core/src/iter/traits/accum.rs"
                    for at, reader, mapping in [(src, read, slots), (dst, target.read, target.relative)]:
                        n, line, col = struct.unpack("<QII", reader(at+8, 16))
                        require(reader(mapping[at], n).endswith(suffix) and
                                (line, col) == ((109, 51) if va == SCAN else (204, 1)), "location")
                    binding["location"] = [line, col]
                elif va == DECODE and off in (124, 187):
                    n = 323 if off == 124 else 6
                    literal = target.read(dst, n)
                    require(read(src, n) == literal != read(src+1, n), "decoder data")
                elif va == DECODE and off == 261:
                    for at, reader, start in [(src, read, addr), (dst, target.read, va)]:
                        cases = [at+d-start for d in struct.unpack("<7i", reader(at, 28))]
                        require(cases == [274]*2+[333]*3+[310]*2, "decoder table")
                elif kind == 9:
                    if off == 706 and va == SCAN:
                        require(label.split("17h")[0] == peer["symbol"].split("17h")[0]
                                and "8grow_one17h" in label, "growth specialization")
                    else:
                        require(label == peer["symbol"], "GOT witness")
                    expected = peer["node"]
                    if expected.startswith("0x"):
                        require(target.relative[dst] == int(expected, 16), "native slot")
                    else:
                        require(node.pointers[dst] == label == expected, "dynamic symbol")
                    if label.startswith("_"):
                        require(any(s["st_value"] == slots[src] for s in symbols.get_symbol_by_name(label)),
                                "linked GOT")
                    else:
                        require(slots[src] == label, "linked import")
                else:
                    stem = label.removeprefix(".text.")
                    require(stem.split(".llvm.")[0] == peer["symbol"].removeprefix(".text.").split(".llvm.")[0]
                            and (kind == 4 or (va, off, kind) == (DECODE, 175, 2)), "external role")
                    sym, = [s for s in symbols.get_symbol_by_name(stem) if s["st_value"] == src]
                    require(sym["st_info"]["type"] == "STT_FUNC" and dst in target.fdes, "external start")
                    binding["external_sizes"] = [sym["st_size"], len(target.body(dst))]
            elif va == WRITE and kind == 2:
                require(off in (282, 289), "write data")
                if off == 282:
                    dst = 0x94440f
                    literal = target.read(dst, 38)
                    require(read(src, 38) == literal != read(src+1, 38) and
                            struct.unpack_from("<I", code, 294)[0] == 38, "write panic literal")
                    binding["literal"] = literal.hex()
                else:
                    dst = 0x64c0f18
                    for at, reader, mapping, suffix in [
                        (src, read, slots, b"rocksdb-0.21.0/src/db_options.rs"),
                        (dst, target.read, target.relative, b"z_vendor/rocksdb/src/db_options.rs"),
                    ]:
                        n, line, column = struct.unpack("<QII", reader(at+8, 16))
                        require((line, column) == (3195, 9) and reader(mapping[at], n).endswith(suffix),
                                "write source location")
                    binding["location"] = [3195, 9]
            elif va == KEY and off == 86:
                dst = 0x64df508
                require(kind == 9 and node.pointers[dst] == slots[src] == label == "memcpy", "key copy")
            elif va == WRITE and kind == 9:
                peer, = [b for b in prior["rows"][hex(WRITE)]["bindings"] if b["offset"] == off]
                require(label == peer["symbol"], "write import")
                dst = int(peer["slot"], 16)
                expected = peer["node"]
                if expected.startswith("0x"):
                    require(target.relative[dst] == int(expected, 16), "write node slot")
                else:
                    require(node.pointers[dst] == expected == label, "write dynamic symbol")
                local = label
                if label.startswith("_R"):
                    symref, = symbols.get_symbol_by_name(label)
                    local = symref["st_value"]
                require(slots.get(src) == local and slots.get(src+1) != local, "write probe slot "+label)
            elif va not in place:
                continue
            elif label == "_Unwind_Resume":
                dst = 0x63f0a50
                require(kind == 4 and code[off-1] == 0xe8, "resume")
                for image, at, mapping in ((target.data, dst, node.pointers), (linked, src, slots)):
                    plt = ELFFile(io.BytesIO(image)).get_section_by_name(".plt")
                    i = at-plt["sh_addr"]
                    stub = plt.data()[i:i+6]
                    require(i >= 0 and stub[:2] == b"\xff\x25" and mapping[ref(stub, at, 2)] == label, "PLT")
            else:
                if label in DB:
                    dst, expected = DB[label]
                    local = label
                elif label.endswith("12handle_error"):
                    alloc, = symbols.get_symbol_by_name(label)
                    dst, expected, local = 0x64df498, 0x141e264, alloc["st_value"]
                elif label == "sdallocx":
                    dst, expected, local = 0x64df4a0, 0x635de30, label
                else:
                    require(label.endswith("16panic_in_cleanup"), "panic")
                    panic, = symbols.get_symbol_by_name(label)
                    dst, expected, local = 0x64df4c0, 0x1680cab, panic["st_value"]
                require(kind == 9 and target.relative[dst] == expected and slots[src] == local and
                        slots.get(src+1) != local and target.relative.get(dst+1) != expected, "GOT")
            binding.update(destination=dst, probe_destination=src)
            struct.pack_into("<i", placed, off, dst-va-off-4)
            require(ref(placed, va, off) == dst and ref(native, va, off) != dst+1, "destination")
        if va in place:
            require(len(row["bindings"]) == place[va] and placed == native, "placement")
            require(placed != target.read(va+1, size) and placed[:-1] != native, "boundaries")
            for off in range(size):
                placed[off] ^= 1
                require(placed != native, "changed byte")
                placed[off] ^= 1
            for item in row["bindings"]:
                off = item["offset"]
                bad = placed.copy()
                struct.pack_into("<i", bad, off, item["destination"]+1-va-off-4)
                require(bad != native, "changed destination")
            row["placed_sha256"] = sha(placed)

    require(len(edges) == sum(map(len, graph.values())) and len(failed) <= 1, "traversal")
    if combined:
        a, b = rows[hex(ERROR)], rows["iterator_error"]
        require(a["linked_va"] != b["linked_va"] and a["object_hex"] == b["object_hex"] and
                a["placed_sha256"] == b["placed_sha256"], "error copies")
        a, b = rows[hex(PARTS)], rows["key_parts"]
        require(a["linked_va"] != b["linked_va"] and a["object_hex"] == b["object_hex"] and
                a["placed_sha256"] == b["placed_sha256"], "pair copies")
        require(len(rows)+len(failed) == 17 and len(seen) == 15, "combined count")
    else:
        require(len(rows) == 9 and len(failed) == 1, "tuple count")
    require(seen[FIRST] == seen[SECOND] and len(set(seen.values())) == len(seen)-1, "wrapper sharing")
    revm.frames(target, elf, rows, linked)
    # Require both the status and decode discriminants in both images.
    for va, off, arg in [(SCAN, 0x331, "eax, 3"), (DECODE, 0x14d, "qword ptr [rbx + 8], 4"),
                         (LOOP, 0x29, "qword ptr [rax]"), (ROW, 0x16, "eax, 3")]:
        rec = rows[hex(va)]
        for start, body in [(va, target.body(va)), (rec["linked_va"], bytes.fromhex(rec["linked_hex"]))]:
            ins = {i.address-start: i.op_str for i in target.disassemble(start, body)}
            require(ins[off] == arg, "tag or dynamic dispatch")
    loop = rows[hex(LOOP)]
    table = landing.records(bytes.fromhex(loop["lsda_hex"]))
    require(table == [(41, 43, 111, 0), (43, 133, 0, 0), (133, 145, 158, 1), (145, 164, 0, 0)], "loop LSDA")
    token = "rows18..Entry" if combined else "SlotKey"
    require(token in seen[ROW][1] and "rowerror..Error" in seen[ROW][1], "row glue")
    return dict(target=SHA, build=build, edges=edges, rows=rows, unequal=failed, loop_sites=table)


if __name__ == "__main__":
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    node, target = h.Node(), u.Target()
    require(Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve(), "separate builds")
    combined = "--combined" in sys.argv
    result = compare(Path(sys.argv[1]), node, target, combined)
    require(result == compare(Path(sys.argv[2]), node, target, combined), "two-build drift")
    if combined:
        require(not result["unequal"], "combined build failed")
        paths = [Path(s) for s in sys.argv[sys.argv.index("--combined")+1:]]
        require(len(paths) == 2 and len(set(p.resolve() for p in paths + list(map(Path, sys.argv[1:3])))) == 4,
                "two separate five-CGU controls")
        control = compare(paths[0], node, target, True)
        require(control == compare(paths[1], node, target, True), "control drift")
        commands = json.loads(json.dumps(result["build"]))
        require(commands["commands"][-1][7] == "-Ccodegen-units=7", "flag")
        commands["commands"][-1][7] = "-Ccodegen-units=5"
        require(commands == control["build"], "only final CGUs change")
        negative, = control["unequal"]
        require(negative["va"] == WRITE, "expected write mismatch")
        result["five_unit_write"] = negative
        print("five-CGU control 0x3d5eba0 extent mismatch 368 / 365")
    raw = json.dumps(result, indent=1).encode()+b"\n"
    path = HERE/("combined.json" if combined else "result.json")
    if "--write" in sys.argv:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, "record drift")
    for va, row in result["rows"].items():
        c = row["comparison"]
        print(va, hex(row["end"]), hex(row["linked_va"]), "raw", c["raw_equal_bytes"], "/", c["bytes"],
              "outside RELA", c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"],
              "placed" if "placed_sha256" in row else "context", "LSDA", len(row.get("lsda_hex", ""))//2)
    for va, off, dst, addr, src in result["edges"]:
        print(hex(va+off-1), "->", hex(dst), "probe", hex(addr+off-1), "->", hex(src))
    print("15 distinct qualifying native extents, two probe copies each for 0x3d57b50 and 0x3d54580" if combined else "0x3d4c440 extent mismatch 585 / 601")
    print("PASS two builds, CFI, LSDA, cleanup placement, shift, truncation and byte controls", sha(raw))
