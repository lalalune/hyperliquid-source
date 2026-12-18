"""RE-004 #3908. Static comparison of first-store removal and its caller."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.with_name("RE-004-node115-spot-twap-placement")
WINDOW_PREFIX = "node115-re004-spot-trigger-removal-"
VA = 0x2d2f510
BOTH = 0x2d2d020


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


views = load(BASE / "census.py")
prior, check, sha, ref = views.prior, views.check, views.sha, views.ref
signal = load(HERE.with_name("RE-004-node115-spot-signal") / "compare.py")
SITES = {VA: [0x2d2d049, 0x2d347e0], BOTH: [0x2c2f210, 0x2d305ab, 0x2d32b38]}
EDGES = [
    (0x2db1cb0, 4, "9entry_ref17h"),
    (0x243fdb0, 4, "6remove17h"),
    (0x24c6240, 4, "binary_search_by"),
    (0x24dfef0, 4, "wrap_copy"),
    (0x2346150, 4, "9from_iter"),
    (0x2442070, 4, "dying_next"),
    (0x2424e80, 4, "remove_entry"),
    (0x64df4a0, 9, "_rjem_sdallocx"),
    (0x2442070, 4, "dying_next"),
    (0x5ee15f, 2, "anon."),
    (0x642faf0, 2, "anon."),
    (0x64df770, 9, "expect_failed"),
    (0x5ee15f, 2, "anon."),
    (0x642fad8, 2, "anon."),
    (0x64df770, 9, "expect_failed"),
    (0x63f0a50, 4, "_Unwind_Resume"),
]


CALLER_EDGES = [
    (VA, 4, "5first17h"),
    (0x64dfb50, 9, "memcmp"),
    (0x24c55a0, 4, "binary_search_by"),
    (0x243f3e0, 4, "6remove17h"),
    (0x24cd630, 4, "binary_search_by"),
    (0x24da590, 4, "wrap_copy"),
    (0x237a500, 4, "9from_iter"),
    (0x244ea80, 4, "dying_next"),
    (0x243f9d0, 4, "6remove17h"),
    (0x24c55a0, 4, "binary_search_by"),
    (0x24cddc0, 4, "6remove17h"),
    (0x236de50, 4, "9from_iter"),
    (0x2470130, 4, "4drop17h"),
    (0x64df4a0, 9, "_rjem_sdallocx"),
    (0x2471630, 4, "4drop17h"),
    (0x2dee0a0, 4, "drop_in_place"),
    (0x64df4c0, 9, "panic_in_cleanup"),
    (0x63f0a50, 4, "_Unwind_Resume"),
]
TWINS = {
    VA: (0x2d2efa0, {0x2db1cb0: 0x2db23f0, 0x243fdb0: 0x243e5f0,
                    0x2346150: 0x23459c0, 0x2424e80: 0x2425150}),
    BOTH: (0x2d2c6e0, {VA: 0x2d2efa0, 0x243f3e0: 0x243f670, 0x237a500: 0x23552b0,
                      0x243f9d0: 0x2440120, 0x236de50: 0x2363980, 0x2dee0a0: 0x2debd20}),
}


def build_delta(records, bodies_sha, census_sha):
    body, report = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, (r, (va, end, role)) in enumerate(zip(records, [
            (VA, 0x2d2fa7b, "trigger removal and empty-account cleanup"),
            (BOTH, 0x2d2d959, "two-store removal and running-account cleanup")], strict=True)):
        check(r["start"] == va and r["end"] == end and r["relocation_qualified"], "extent")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="assets", target="node115",
                            label=f"Spot TWAP {role} ({va:#x})", start=va, end=end,
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=body, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})


def frame_data(image, obj, frame, name):
    syms = obj.get_section_by_name(".symtab")
    refs = {}
    for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        symbol = syms.get_symbol(rel["r_info_sym"])
        check(rel["r_info_type"] == 2 and not rel["r_addend"], "frame PC32")
        refs[rel["r_offset"]] = symbol.name or obj.get_section(symbol["st_shndx"]).name
    start, = [pos-8 for pos, label in refs.items() if label == ".text." + name]
    eh = obj.get_section_by_name(".eh_frame").data()
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality")
    sc = eh[cie:cie+32]
    tc = ref.blob_at(image, frame["cie"], 32)
    check(sc[:19]+sc[23:] == tc[:19]+tc[23:], "CIE")
    sf = signal.frame(eh, start)
    tf = ref.blob_at(image, frame["fde"], 84)
    check(len(sf) == len(tf) and sf[:4]+sf[12:17]+sf[21:] == tf[:4]+tf[12:17]+tf[21:], "CFI")
    check(refs[start+17] == ".gcc_except_table." + name, "exception table reference")
    table = obj.get_section_by_name(refs[start+17]).data()
    size = 24 if frame["start"] == VA else 60
    native = ref.blob_at(image, frame["lsda"], size)
    check(table == native and table[0] == 255, "LSDA")
    return dict(source_fde=sf.hex(), target_fde=tf.hex(), source_cie=sc.hex(), target_cie=tc.hex(),
                source_lsda=table.hex(), target_lsda=native.hex())


def helper(objects, symbol, image, dest):
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                   if s.name == symbol and s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
    start, end = image.exact_fde(dest)
    raw = obj.get_section(sym["st_shndx"]).data()
    check(start == dest and not sym["st_value"] and len(raw) == sym["st_size"], "helper bounds")
    native = ref.blob_at(image, dest, end-start)
    if len(raw) != len(native):
        check((dest, len(raw), len(native)) == (0x2470130, 96, 1065), "helper size")
        return dict(source_sha256=sha(raw), target_sha256=sha(native), source_hex=raw.hex(),
                    target_hex=native.hex(), source_length=len(raw), target_length=len(native),
                    relocation_qualified=False)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    operands = {}
    for x in decoder.disasm(raw, 0):
        if x.imm_size == 4 and x.bytes[0] in (0xe8, 0xe9):
            operands[x.address+x.imm_offset] = 4
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in x.operands):
            check(x.disp_size == 4, "displacement size")
            operands[x.address+x.disp_offset] = 9 if x.mnemonic in ("call", "jmp", "mov") else 2
    fields, edges = [], []
    table = obj.get_section_by_name(".rela.text." + symbol)
    for off, (kind, addend, label) in (prior.references(obj, symbol) if table else {}).items():
        check(operands[off] == kind and raw[off:off+4] == bytes(4), f"helper operand {dest:x} {off:x} {kind} {operands[off]} {label.name}")
        fields.append(dict(offset=off, width=4, kind=kind, addend=addend))
        dest_va = signal.dest(native, dest, off)
        edges.append([off, label.name or obj.get_section(label["st_shndx"]).name, hex(dest_va)])
    return dict(source_sha256=sha(raw), target_sha256=sha(native), fields=fields, edges=edges,
                **views.metrics(raw, native, fields))


def bindings(image, obj, objects, name, source, target, decoder, va, expected_edges, seen):
    rels = prior.references(obj, name)
    fields, edges = [], []
    ins = list(decoder.disasm(source, 0))
    check(sum(x.size for x in ins) == len(source), "decode")
    for x in ins:
        if x.group(cs.CS_GRP_JUMP):
            check(x.operands[0].imm in {i.address for i in ins}, "branch boundary")
        if x.mnemonic == "call" and x.bytes[0] == 0xe8:
            offset, kind = x.address+x.imm_offset, 4
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in x.operands):
            offset, kind = x.address+x.disp_offset, 9 if x.mnemonic in ("call", "mov") else 2
            check(x.mnemonic in ("call", "lea", "mov"), "RIP form")
        elif x.mnemonic == "call":
            check(va+x.address == 0x2d2d0e3 and x.op_str == "r14" and edges[-1]["symbol"] == "memcmp",
                  "register call")
            edges[-1]["register_call"] = hex(va+x.address)
            continue
        else:
            continue
        dest, expected, role = expected_edges[len(edges)]
        typ, addend, sym = rels.pop(offset)
        check(offset+4 == x.address+x.size and source[offset:offset+4] == bytes(4), "disp32")
        label = sym.name or obj.get_section(sym["st_shndx"]).name.removeprefix(".text.")
        check(kind == typ == expected and addend == -4 and role in label, "symbol or type")
        if not sym.name:
            local, = obj.get_section_by_name(".symtab").get_symbol_by_name(label)
            check(local["st_info"]["bind"] == "STB_LOCAL" and local["st_shndx"] == sym["st_shndx"]
                  and local["st_value"] == 0, "local edge")
        check(signal.dest(target, va, offset) == dest, "target binding")
        check(seen.setdefault(label, dest) == dest, "symbol bound twice")
        e = dict(site=hex(va+x.address), symbol=label, binding=hex(dest))
        if kind == 4 and dest != 0x63f0a50:
            e["helper"] = helper(objects, label, image, dest)
        elif dest in (0x63f0a50, 0x64df4a0):
            e.update(prior.bind(image, obj, objects, dest, (kind, addend, sym)))
        elif dest == 0x64dfb50:
            elf = ELFFile(io.BytesIO(image.blob))
            rela = elf.get_section_by_name(".rela.dyn")
            r, = [r for r in rela.iter_relocations() if r["r_offset"] == dest]
            check(r["r_info_type"] == 6 and not r["r_addend"]
                  and elf.get_section(rela["sh_link"]).get_symbol(r["r_info_sym"]).name == label == "memcmp",
                  "dynamic memcmp")
            e["resolution"] = "R_X86_64_GLOB_DAT"
        elif dest == 0x64df4c0:
            check(image.relative()[dest] == 0x1680cab, "panic_in_cleanup")
            e["resolved"] = hex(image.relative()[dest])
        elif dest == 0x64df770:
            check(image.relative()[dest] == 0x1680bd0, "expect_failed")
            e["resolved"] = hex(image.relative()[dest])
        elif dest == 0x5ee15f:
            message = prior.contents(obj, sym, objects)[:20]
            check(message == ref.blob_at(image, dest, 20) == b"Out of bounds access", "panic message")
            e["literal"] = message.decode()
        else:
            loc = struct.unpack_from("<QII", prior.contents(obj, sym, objects), 8)
            native = struct.unpack("<QII", ref.blob_at(image, dest+8, 16))
            path = ref.blob_at(image, image.relative()[dest], native[0])
            check(path == b"base/src/l1_map/entry.rs" and all(loc), "location")
            check(native[1:] == ((64, 17) if dest == 0x642faf0 else (60, 13)), "line")
            e.update(source_location=loc, target_location=native, target_file=path.decode())
        fields.append(dict(offset=offset, width=4, kind=typ, addend=addend))
        edges.append(e)
    check(not rels and len(edges) == len(expected_edges), "relocations")
    return fields, edges, len(ins)


def analyze(directory):
    image = ref.x.load_image(expected=views.DIGEST)
    frames = {f["start"]: f for f in prior.eh_frame_records(image.blob, image.sections)[1]}
    base, text = image.text_bytes()
    xrefs = {}
    for va, end in [(VA, 0x2d2fa7b), (BOTH, 0x2d2d959)]:
        check(frames[va]["end"] == end and image.exact_fde(va) == (va, end), "FDE")
        signal.VA, signal.SITES = va, SITES
        xrefs[hex(va)] = signal.incoming(text, base, frames)[va]
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in directory.glob("view_probe*twap_views*rcgu.o.rcgu.o")]
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    seen, records, bodies = {}, [], b""
    for va, role, expected in [(VA, "5first17h", EDGES), (BOTH, "4both17h", CALLER_EDGES)]:
        (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                       if s["st_info"]["type"] == "STT_FUNC" and role in s.name]
        name = sym.name
        raw = obj.get_section(sym["st_shndx"]).data()
        target = ref.blob_at(image, va, frames[va]["end"]-va)
        check(sym["st_info"]["bind"] == "STB_LOCAL" and sym["st_value"] == 0
              and len(raw) == sym["st_size"] == len(target), "symbol")
        fields, edges, count = bindings(image, obj, objects, name, raw, target, decoder, va, expected, seen)
        metrics = views.metrics(raw, target, fields)
        check(metrics["relocation_qualified"], "non-relocation mismatch")
        views.place(va, raw, target, fields, edges)
        controls = views.controls(va, raw, target, fields, edges)
        hits = views.matches(image, raw, fields)
        twin, differences = TWINS[va]
        check(hits == [hex(twin), hex(va)] and image.exact_fde(twin) == (twin, twin+len(raw)), "text hits")
        alternate = ref.blob_at(image, twin, len(raw))
        changed = {}
        for edge, field in zip(edges, fields, strict=True):
            other = signal.dest(alternate, twin, field["offset"])
            if int(edge["binding"], 16) != other:
                changed[edge["binding"]] = hex(other)
        check(changed == {hex(k): hex(v) for k, v in differences.items()}, "twin bindings")
        if va == BOTH:
            check(edges[0]["symbol"] == records[0]["symbol"] and
                  edges[0]["helper"]["source_sha256"] == sha(bodies), "first-store linkage")
            check(edges[2]["symbol"] == edges[9]["symbol"], "shared account search")
        summary = {e["binding"]: e["helper"]["relocation_qualified"] for e in edges if "helper" in e}
        print("Direct helpers outside relocation fields", summary)
        record = dict(**frames[va], **metrics, **controls, source_offset=len(bodies), instructions=count, symbol=name,
                      target_body_sha256=sha(target), source_body_sha256=sha(raw),
                      relocations=fields, edges=edges, masked_text_hits=hits, uncredited_twin_changes=changed,
                      unwind=frame_data(image, obj, frames[va], name))
        records.append(record)
        bodies += raw
        print(hex(va), len(raw), metrics["raw_equal_bytes"], "raw equal,", len(fields), "fields,", hits)
        print("CFI and LSDA agree.", controls)
    return dict(target=views.DIGEST, records=records, xrefs=xrefs), bodies


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    doc, bodies = analyze(args.objects)
    for file, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
        print(file, sha(data))
