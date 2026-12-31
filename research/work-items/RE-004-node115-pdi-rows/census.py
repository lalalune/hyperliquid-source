"""RE-004 #3908. Recover the row count supplied to the asset range."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
PACKETS = ROOT/"research/work-items"
DRIVER = PACKETS/"RE-004-node115-asset-price-triple/register.py"
WINDOW_PREFIX = "node115-re004-pdi-rows-"
S = runpy.run_path(str(PACKETS/"RE-004-node115-spot-slot-collection/census.py"))
L = runpy.run_path(str(PACKETS/"RE-004-node115-spot-batch-linked/verify.py"))
D, Q, Image, sha, check = (L[k] for k in ("D", "Q", "Image", "sha", "check"))

ROW, DROP, META, CALLER = 0x23225a0, 0x2312610, 0x2cd3b70, 0x2bdf8f0
ALLOC, MEMCPY, FREE, ERROR = 0x64df480, 0x64df508, 0x64df4a0, 0x64df498
RESUME = 0x63f0a50
SLOTS = {ALLOC: "_rjem_malloc", MEMCPY: "memcpy", FREE: "_rjem_sdallocx",
         ERROR: "7raw_vec12handle_error"}
ROLES = {ROW: "10clone_rows17h", DROP: "drop_in_place$LT$alloc..vec..Vec$LT$rows..Row"}
DEST = {ROW: [ALLOC, ALLOC, MEMCPY, ERROR, ERROR, DROP, RESUME], DROP: [FREE, FREE]}
LABELS = {ROW: "Clone the asset rows that determine the PDI range"}
CALLS = {ROW: [0x2cd3b89]}


def objects(path):
    result = {}
    for p in path.glob("rows.rows*.rcgu.o"):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for va, role in ROLES.items():
                if role not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(va not in result and sym["st_value"] == 0 and
                      sym["st_size"] == len(sec.data()), "symbol extent " + role)
                result[va] = (obj, sym.name, sec)
    check(result.keys() == ROLES.keys(), "missing body")
    return result


def analyze(node, image, directory):
    model = Image(directory/"rows")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    links = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = objects(directory)
    blob, records = bytearray(), []
    for va in ROLES:
        elf, name, sec = objs[va]
        raw, target = sec.data(), node.code(va)
        addr = links[name]
        linked = model.code(addr)
        check(len(raw) == len(target) == len(linked), "extent " + hex(va))

        fields = list(D["relocations"](elf, sec))
        bases = DEST[va]
        for f, dest in zip(fields, bases, strict=True):
            kind = 9 if dest in SLOTS else 4
            role = SLOTS.get(dest, objs[DROP][1] if dest == DROP else "_Unwind_Resume")
            check((f["kind"], f["addend"]) == (kind, -4) and role in f["symbol"], "callee role")
        placed = D["verify_section"](node, sec, va, ".text", fields, bases)
        operands = {i.address-va+off: i for i in node.instructions(va)
                    for off, width in [(i.imm_offset, i.imm_size), (i.disp_offset, i.disp_size)]
                    if width == 4 or (off == i.disp_offset and "rip" in i.op_str and off+4 == i.size)}
        edges = []
        for f, dest in zip(fields, bases, strict=True):
            off = f["offset"]
            ins = operands[off]
            check(ins.address+ins.size >= va+off+4, "operand position")
            if dest in objs:
                actual = addr+off+4+struct.unpack_from("<i", linked, off)[0]
                check(ins.mnemonic == "call" and Q["direct"](ins) == dest and
                      linked[off-1] == 0xe8 and actual == links[objs[dest][1]], "linked call")
                edges.append(list(map(hex, [ins.address, dest, addr+off-1, actual])))
        masks = [{k: v for k, v in f.items() if k != "symbol"} for f in fields]
        stats = Q["compare"](raw, target, masks)
        check(stats["relocation_qualified"], "unmasked difference")
        cfi, src = node.cfi(va), model.cfi(addr)
        check(cfi.rstrip(b"\0") == src.rstrip(b"\0"), "CFI " + hex(va))
        check(node.sites(va) == model.sites(addr), "LSDA " + hex(va))
        rec = dict(**node.frame(va), **stats, name=name, source_offset=len(blob),
                   source_body_sha256=sha(raw), target_body_sha256=sha(target),
                   placed_sha256=sha(placed), relocations=masks, symbols=[f["symbol"] for f in fields],
                   bases=list(map(hex, bases)), linked_address=hex(addr), edges=edges,
                   target_cfi=cfi.hex(), compiled_cfi=src.hex(), sites=node.sites(va))
        if va in LABELS:
            rec["callers"] = S["base"].callers(image, va, CALLS[va])
            rec["shape_matches"] = S["twins"](image, raw, masks)
            check(rec["shape_matches"] == [hex(ROW)], "unique row body")
        blob.extend(raw)
        records.append(rec)
    check(records[0]["edges"] and len(records[0]["edges"]) == 1, "drop edge")
    return bytes(blob), records


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str((HERE/file).relative_to(ROOT)) for file in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records[:1]):
        va = r["start"]
        check(r["relocation_qualified"] and va in LABELS, "window")
        windows.append(dict(id=WINDOW_PREFIX+format(va, "x"), component="assets", target="node115",
                            label=LABELS[va], start=va, end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 and Rust FDEs with STT_FUNC, CFI and LSDA",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


FLOW = """
2be07fa mov rbx, qword ptr [rax + 0x7c8]
2be0804 lea rbp, [rsp + 0x60]
2be0830 imul r14, r12, 0x510
2be0837 lea rsi, [rbx + r14]
2be083b mov rdi, rbp
2be0843 call 0x2cd3b70
2cd3b7e mov r14, rsi
2cd3b81 mov rbx, rdi
2cd3b84 lea rdi, [rsp + 0x40]
2cd3b89 call 0x23225a0
23225b3 mov rbp, qword ptr [rsi + 0x10]
23226aa mov qword ptr [rax + 0x10], rbp
2cd3b8e mov r13, qword ptr [r14 + 0x50]
2cd3c7f mov rax, qword ptr [rsp + 0x50]
2cd3c84 mov qword ptr [rbx + 0x10], rax
2cd3c88 mov qword ptr [rbx + 0x50], r13
2be0848 mov rax, qword ptr [rsp + 0x70]
2be084d mov qword ptr [rsp + 0x3f8], 0
2be0859 mov qword ptr [rsp + 0x400], rax
2be0861 mov qword ptr [rsp + 0x3f0], rbp
2be086c lea rsi, [rsp + 0x3f0]
2be0874 call 0x22b3160
"""


def check_flow(node, image):
    lines = {i.address: i for va in (CALLER, META, ROW) for i in node.instructions(va)}
    result = []
    for line in FLOW.strip().splitlines():
        addr, text = line.split(" ", 1)
        i = lines[int(addr, 16)]
        check(i.mnemonic + " " + i.op_str == text, line)
        result.append([addr, i.bytes.hex(), text])
    return dict(frames=[node.frame(v) for v in (CALLER, META)], instructions=result,
                meta_calls=S["base"].callers(image, META, [0x2be0843, 0x2c3019e]))


def main(out, generate):
    node = Image(Q["NODE"])
    image = S["base"].ref.x.load_image(expected=Q["SHA"])
    slots = L["dynamic"](node)
    check([slots[v] for v in (ALLOC, ERROR, FREE)] == [(8, 0x6355830), (8, 0x141e264),
                                                       (8, 0x635de30)], "allocator slots")
    blob, records = analyze(node, image, out/"a")
    check((blob, records) == analyze(node, image, out/"b"), "build drift")
    elf, name, sec = objects(out/"control")[ROW]
    check(len(sec.data()) != len(node.code(ROW)), "four CGUs matched")
    ctrl = dict(name=name, length=len(sec.data()), body=sec.data().hex(),
                relocations=list(D["relocations"](elf, sec)))
    doc = dict(node_sha256=Q["SHA"], records=records, flow=check_flow(node, image),
               control=ctrl, external=D["external_edges"](node))
    for file, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, "stale "+file)
        print(file, sha(data))
    print("RE-004 #115", Q["SHA"], "two builds agree")
    for r in records:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw,",
              len(r["relocations"]), "placements, CFI/LSDA agree", r.get("shape_matches", "-"))
    print(len(doc["flow"]["instructions"]), "flow observations, four-CGU extent", ctrl["length"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
