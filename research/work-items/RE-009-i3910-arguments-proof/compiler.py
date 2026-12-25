"""Export compiler evidence from build outputs only. No node input."""
import argparse
import io
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from elf_records import Image, check, encode, frame, i32, location, only, relas, sha
from trials import variants


def producer(root):
    objects = []
    for path in root.glob("probe.libbase.*.rcgu.o.rcgu.o"):
        data = path.read_bytes()
        elf = ELFFile(io.BytesIO(data))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and "16argument_summary" in sym.name:
                section = elf.get_section(sym["st_shndx"])
                check(elf["e_type"] == "ET_REL" and sym["st_value"] == 0 and
                      sym["st_size"] == section["sh_size"] and section.name == ".text." + sym.name,
                      "whole compiler STT_FUNC")
                objects.append((elf, section, sym.name, sha(data)))
    return only(objects)


def unwind(elf, section, img, va, n):
    eh = elf.get_section_by_name(".eh_frame")
    refs = {pos: (kind, sym, val + add) for pos, kind, add, sym, _, val, _ in relas(elf, eh)}
    f = only(pos - 8 for pos, row in refs.items() if row == (2, section.name, 0))
    data = eh.data()
    fde = frame(data, f)
    c = f + 4 - i32(fde, 4)
    cie = frame(data, c)
    table = ".gcc_except_table." + section.name[6:]
    check(refs[f + 17] == (2, table, 0) and refs[c + 19] == (2, "DW.ref.rust_eh_personality", 0),
          "unwind relocations")
    check(struct.unpack_from("<iIBi", fde, 8) == (0, n, 4, 0), "object FDE range")
    ls = elf.get_section_by_name(table)
    check(not list(relas(elf, ls)), "unexpected LSDA fixups")
    lsda = ls.data()
    lf, lc, ll = img.unwind(va)
    fbody, cbody = img.frame(lf), img.frame(lc)
    check(fbody[12:17] == fde[12:17] and fbody[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0"),
          "link changed CFI")
    check(cbody[:19] == cie[:19] and cbody[23:] == cie[23:] and img.read(ll, len(lsda)) == lsda,
          "link changed CIE or LSDA")
    ptr = lc + 19 + i32(cbody, 19)
    kind, personality, _ = img.dynamic[ptr]
    check(kind == 8 and any(s.name == "rust_eh_personality" and s["st_value"] == personality
                            for s in img.sections[".symtab"].iter_symbols()), "linked personality")
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), linked_fde=fbody.hex(),
                linked_cie=cbody.hex(), linked_lsda_va=ll), personality


def label(sym, img, base):
    if sym.startswith(("anon.", ".data.rel.ro.")):
        loc = location(img, base)
        if loc["file"] == "base/src/build_mode.rs":
            return "assert_location" if loc["column"] == 13 else "slice_location"
        return "memchr_" + str(loc["line"])
    if sym.startswith(".Lanon."):
        return "format"
    if sym.startswith(".rodata."):
        return "assert_text" if img.read(base, 1) == b"a" else "needle"
    if sym.startswith(".LCPI"):
        return "vector_" + str(img.read(base, 1)[0])
    tags = {"7args_os": "args_os", "8Iterator4next": "args_next", "12trim_matches": "trim",
            "6StringNtNt": "string_display", "3fmtReNt": "str_display", "12format_inner": "format_inner",
            "13simd_contains": "simd_mask", "7memrchr": "memrchr", "12handle_error": "handle_error",
            "16slice_index_fail": "slice_index_fail", "9panicking5panic": "panic",
            "16slice_error_fail": "slice_error_fail", "8IntoIter": "args_drop",
            "16panic_in_cleanup": "panic_in_cleanup", "_rjem_malloc": "malloc",
            "_rjem_sdallocx": "sdallocx", "memcpy": "memcpy", "_Unwind_Resume": "resume"}
    return only(role for needle, role in tags.items() if needle in sym)


def extract(root, full):
    elf, section, name, obj_sha = producer(root)
    raw = section.data()
    img = Image((root / "libprobe.so").read_bytes())
    addr = only(s["st_value"] for s in img.sections[".symtab"].iter_symbols()
                if s.name == name and s["st_size"] == len(raw) and s["st_info"]["type"] == "STT_FUNC")
    linked = img.read(addr, len(raw))
    text = img.sections[".text"]
    link = {pos: (ty, add, sym) for pos, ty, add, sym, *_ in relas(img.elf, text)}
    rows = list(relas(elf, section))
    fields = [r[0] for r in rows]
    check(fields == sorted(p - addr for p in link if addr <= p < addr + len(raw)), "linked field census")
    mask = {off + j for off in fields for j in range(4)}
    check(all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, linked, strict=True))),
          "linker changed non-field bytes")
    out = dict(symbol=name, object_sha256=obj_sha, object_hex=raw.hex(),
               link_va=addr, linked_hex=linked.hex(), link_sha256=sha(img.data),
               field_offsets=fields)
    if not full:
        return out

    out["unwind"], personality = unwind(elf, section, img, addr, len(raw))
    funcs, payloads, refs = {}, {}, []

    def add_function(role, va):
        if role in funcs:
            check(funcs[role]["va"] == va, "callee differs")
            return
        fde = img.frame(img.frames[va])
        size = i32(fde, 12)
        check(any(s["st_value"] == va and s["st_size"] == size and s["st_info"]["type"] == "STT_FUNC"
                  for s in img.sections[".symtab"].iter_symbols()), ("callee extent", role))
        rels = [dict(offset=p-va, kind=ty, addend=add, symbol=sym)
                for p, (ty, add, sym) in sorted(link.items()) if va <= p < va + size]
        check(all(f["kind"] in (2, 4, 9) for f in rels), "callee fixup width")
        funcs[role] = dict(va=va, text=img.read(va, size).hex(), fields=rels)

    add_function("personality", personality)
    for off, ty, add, sym, dst, pos, n in rows:
        check(ty == link[addr + off][0] and i32(raw, off) == 0, "linker relocation kind or placeholder")
        effective = addr + off + 4 + i32(linked, off)
        base = effective - 4 - add
        key = label(sym, img, base)
        refs.append(dict(offset=off, kind=ty, addend=add, symbol=sym, role=key, linked_va=effective))
        if ty == 9:
            kind, ptr, imp = img.dynamic[base]
            if kind == 8:
                add_function(key, ptr)
            else:
                check(kind == 6 and imp == sym and key in ("malloc", "sdallocx", "memcpy"),
                      "allocator or copy import")
        elif key == "resume":
            check(img.plt_slot("_Unwind_Resume")[0] == base, "unwind PLT")
        elif key.startswith("memchr_") or key.endswith("_location"):
            loc = location(img, base)
            if key.endswith("_location"):
                entry = dst.data()
                off0, ty0, add0, _, sec0, pos0, _ = only(relas(elf, dst))
                check((off0, ty0) == (0, 1) and entry[:8] == bytes(8), "Location relocation")
                length, ln, col = struct.unpack("<QII", entry[8:])
                path = sec0.data()[pos0+add0:pos0+add0+length+1]
                check((path, ln, col) == (loc["file"].encode()+b"\0", loc["line"], loc["column"]),
                      "source Location")
                payloads["source_file"] = path.hex()
            payloads[key] = loc
        elif dst is not None and dst.name.startswith(".rodata"):
            length = 16 if key.startswith("vector_") else n or dst["sh_size"]
            literal = dst.data()[pos:pos+length]
            check(len(literal) == length and literal == img.read(base, length), "linked data payload")
            payloads[key] = literal.hex()
        else:
            add_function(key, base)
    for role in ("trim", "str_display", "string_display"):
        fn = funcs[role]
        for field in fn["fields"]:
            off = field["offset"]
            dest = fn["va"] + off + 4 + i32(bytes.fromhex(fn["text"]), off)
            kind, linked_data, _ = img.dynamic[dest]
            check(field["kind"] == 9 and kind == 8, "helper GOT slot")
            if role == "trim":
                check("WHITESPACE_MAP" in field["symbol"], "trim lookup")
                payloads["whitespace"] = img.read(linked_data, 256).hex()
            else:
                check("9Formatter3pad" in field["symbol"], "formatter reference")
                add_function("formatter_pad", linked_data)
    out.update(references=refs, payloads=payloads, functions=funcs)
    return out


def export(root):
    out = {}
    for name, limit, source in variants():
        row = extract(root / name, name in ("a", "b", "case_change", "shift_lines"))
        row.update(source_sha256=sha(source.encode()), import_limit=limit)
        print(name, "size", len(row["object_hex"])//2, "fields", len(row["field_offsets"]),
              "object", row["object_sha256"])
        if name == "b":
            check(row == out["a"], "independent builds differed")
        elif name in ("case_change", "shift_lines"):
            del row["functions"], row["unwind"]
        if name != "b":
            out[name] = row
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    opts = parser.parse_args()
    opts.output.write_bytes(encode(export(opts.root)))
