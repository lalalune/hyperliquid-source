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


def compare(folder, node, target):
    build = json.loads((folder/"build.json").read_bytes())
    for name, digest in build["inputs"].items():
        require(sha((folder/name).read_bytes()) == digest, "source drift")
    require((folder/"rows.rs").read_bytes() == (HERE/"rows.rs").read_bytes(), "row source")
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

    objects = [*folder.glob("linked.linked*.rcgu.o"), *folder.glob("linked.rows18*.rcgu.o")]
    funcs = h.functions(objects, "", strict=False)
    text = elf.get_section_by_name(".text")
    base = text["sh_addr"]
    root, = symbols.get_symbol_by_name("remove_batch")
    todo = [(ROOT, root["st_value"], root.name)]
    seen, rows, failed, edges = {}, {}, [], []
    while todo:
        va, addr, name = todo.pop(0)
        if va in seen:
            require(seen[va] == (addr, name), "inconsistent reference")
            continue
        seen[va] = (addr, name)
        sym, = [s for s in symbols.get_symbol_by_name(name) if s["st_value"] == addr]
        size = sym["st_size"]
        require(sym["st_info"]["type"] == "STT_FUNC" and 0 <= addr-base <= text.data_size-size, "symbol")
        code = text.data()[addr-base:addr-base+size]
        fn, = [f for f in funcs if f.name == name and len(f.body) == size and
               h.byte_progress.compare(f.body, code, f.relocations)["relocation_qualified"]]
        native = target.body(va)
        require(node.body(va) == native and target.fdes[va]["end"] == va+len(native), "FDE")
        if va == BATCH:
            require((size, len(native)) == (585, 601), "review batch")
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
        rows[hex(va)] = row
        placed = bytearray(fn.body)
        for field, binding in zip(fn.fields, row["bindings"], strict=True):
            off, label, kind = binding["offset"], binding["symbol"], binding["kind"]
            require(field["offset"] == off and field["addend"] == -4 and
                    fn.body[off:off+4] == bytes(4), "nonstandard RELA")
            src = ref(code, addr, off)
            if off in EDGES.get(va, {}):
                dst = EDGES[va][off]
                require(kind == 4 and code[off-1] == 0xe8 and ref(native, va, off) == dst, "edge")
                todo.append((dst, src, label.removeprefix(".text.")))
                edges.append([va, off, dst, addr, src])
            elif va not in CLEANUP:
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
                if label == "sdallocx":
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
        if va in CLEANUP:
            require(len(row["bindings"]) == CLEANUP[va] and placed == native, "placement")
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

    require(len(edges) == 12 and len(rows) == 9 and len(failed) == 1, "traversal")
    require(seen[FIRST] == seen[SECOND] and len(set(seen.values())) == 9, "wrapper sharing")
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
    require("SlotKey" in seen[ROW][1] and "rowerror..Error" in seen[ROW][1], "tuple glue")
    return dict(target=SHA, build=build, edges=edges, rows=rows, unequal=failed, loop_sites=table)


if __name__ == "__main__":
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    node, target = h.Node(), u.Target()
    require(Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve(), "separate builds")
    result = compare(Path(sys.argv[1]), node, target)
    require(result == compare(Path(sys.argv[2]), node, target), "two-build drift")
    raw = json.dumps(result, indent=1).encode()+b"\n"
    path = HERE/"result.json"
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
    print("0x3d4c440 extent mismatch 585 / 601")
    print("PASS two builds, CFI, LSDA, cleanup placement, shift, truncation and byte controls", sha(raw))
