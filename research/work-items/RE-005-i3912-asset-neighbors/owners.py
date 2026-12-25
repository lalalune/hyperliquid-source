"""Three bracketed FDEs outside the action codec. Only the name parser qualifies."""
from collections import Counter
from pathlib import Path
import argparse
import bisect
import json
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

from neighbors import CIE, HERE, ROOT, SHA, digest, direct, encode, func, readers, require, symbol_name, word
import participants

# ELF start, end, FDE, LSDA, compiler extent.
CASES = {
    "parse": (0x44b7020, 0x44b76d8, 0x12a68d0, 0x33bcf8, 1720),
    "perp": (0x50a8630, 0x50a8b07, 0x13175f4, 0x38a518, 1269),
    "spot": (0x50a8b10, 0x50a900f, 0x1317648, 0x38a530, 1306),
}
SLOT = 0x64e7fa0
ROUTES = (0x2cf0c40, 0x532ef40, 0x532f3a0)
FLUSH = {"perp": (0x593a7a0, 0x593b2f0), "spot": (0x593be40, 0x593cad0)}
CALLS = {
    0x44e55a0: "trim_end_matches", 0x43cd5b0: "is_contained_in", 0x3d715e0: "spec_from_iter_nested",
    0x44e5300: "trim_matches", 0x44b6f90: "trimmed", 0x63f0a50: "_Unwind_Resume",
}
POINTERS = {
    0x64dfcb8: ("StrSearcher", 0x167ff90), 0x64df498: ("handle_error", 0x141e264),
    0x64df480: ("_rjem_malloc", 0x6355830), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df508: ("memcpy", None), 0x64e0f70: ("duration_from_seconds", 0x15ed960),
    0x64e0f78: ("overflowing_add_signed", 0x162a9a0), 0x64e0aa0: ("add_days", 0x16290d0),
    0x64e96c0: ("from_millis", 0x3d4f490), 0x64dfc30: ("WHITESPACE_MAP", 0x479266),
}
LITERALS = {0x7d2b95: b"valid_forever", 0x7d2ba2: b"valid_until", 0x458ff0: struct.pack("<d", 7776000.),
            0x4679d0: bytes.fromhex("ded6ff7f7f510100ffc99a3b")}


def external_data(directory, name):
    for path in sorted(directory.glob("*.rcgu.o")):
        if "no-opt" in path.name or name.encode() not in path.read_bytes():
            continue
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if symbol.name == name and isinstance(symbol["st_shndx"], int):
                    data, pos = elf.get_section(symbol["st_shndx"]).data(), symbol["st_value"]
                    return data[pos:pos+symbol["st_size"]]
    raise ValueError("unresolved compiler data")


def extract(directory):
    out = {}
    for folder, stem in (("name", "names"), ("participants", "side")):
        for path in sorted((directory / folder).glob(f"{stem}.{stem}.*.rcgu.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "unlinked ELF")
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    key = sym.name
                    if key not in CASES or sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    relas = elf.get_section_by_name(".rela"+sec.name)
                    require(key not in out and sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"] and
                            relas["sh_info"] == sym["st_shndx"] and relas["sh_type"] == "SHT_RELA", "whole symbol")
                    rows = []
                    for r in relas.iter_relocations():
                        ref = symbols.get_symbol(r["r_info_sym"])
                        f = dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                                 symbol=symbol_name(elf, ref))
                        if f["kind"] == 2:
                            if ref["st_shndx"] == "SHN_UNDEF":
                                data = external_data(path.parent, ref.name)
                            else:
                                payload = elf.get_section(ref["st_shndx"]).data()
                                data = payload[ref["st_value"]:]
                            f["constant"] = data.hex()
                        rows.append(f)
                    lsda = elf.get_section_by_name(".gcc_except_table."+key)
                    require(elf.get_section_by_name(".rela"+lsda.name) is None, "exception table")
                    out[key] = dict(body=sec.data().hex(), sha256=digest(sec.data()), fields=rows,
                                    object=path.name, object_sha256=digest(path.read_bytes()), lsda=lsda.data().hex())
                    if key == "parse":
                        out[key]["unwind"] = frame_record(elf, symbols)
                        out[key]["helpers"] = helper_sizes(elf, symbols)
    require(set(out) == set(CASES), "models")
    return out


def helper_sizes(elf, symbols):
    names = ("is_contained_in", "trim_end_matches", "trim_matches", "spec_from_iter_nested", "trimmed")
    sizes = {}
    for name in names:
        sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
                s["st_size"] and name in s.name]
        body = elf.get_section(sym["st_shndx"]).data()
        require(len(body) == sym["st_size"], "helper extent")
        sizes[name] = dict(size=len(body), sha256=digest(body))
    return sizes


def frame_record(elf, symbols):
    frames = {r["r_offset"]: (r["r_info_type"], r["r_addend"], symbol_name(elf, symbols.get_symbol(r["r_info_sym"])))
              for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()}
    data = elf.get_section_by_name(".eh_frame").data()
    fde, = [at-8 for at, info in frames.items() if info == (2, 0, ".text.parse")]
    cie = fde + 4 - word(data, fde+4)
    require(frames[fde+17] == (2, 0, ".gcc_except_table.parse") and
            frames[cie+19] == (2, 0, "DW.ref.rust_eh_personality"), "parser CIE and LSDA relocations")
    return dict(fde=data[fde:fde+4+word(data, fde)].hex(), fde_offset=fde, cie_offset=cie,
                cie=data[cie:cie+4+word(data, cie)].hex())


def landing_rows(data, length):
    """Rust zPLR cleanup table, uleb128 call-site encoding."""
    require(data[:3] == b"\xff\xff\x01" and data[3] < 128, "LSDA format")
    end = data[3] + 4
    require(end <= len(data) and not any(data[end:]), "LSDA padding")
    pos, rows = 4, []

    def integer():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            require(pos < end, "truncated LSDA")
            item = data[pos]
            pos += 1
            value |= (item & 127) << shift
            if item < 128:
                return value
        raise ValueError("uleb128 overflow")

    while pos < end:
        start, size, pad, action = (integer() for _ in range(4))
        require(action == 0 and start+size <= length and pad < length, "cleanup extent")
        rows.append([start, start+size, pad])
    require(rows[0][0] == 0 and rows[-1][1] == length and
            all(left[1] == right[0] for left, right in zip(rows, rows[1:])), "LSDA partition")
    return rows


def boundaries(image, key):
    start, end, address, lsda, _ = CASES[key]
    fde = image.read(address, 84, ".eh_frame")
    require(word(fde, 0) == 80 and address+4-word(fde, 4) == CIE and address+8+word(fde, 8) == start and
            word(fde, 12) == end-start and image.fdes[start] == end and fde[16] == 4 and
            address+17+word(fde, 17) == lsda, "complete owner FDE")
    table = image.read(lsda, 48 if key == "parse" else 24, ".gcc_except_table")
    return dict(start=start, end=end, fde=address, fde_bytes=fde.hex(), lsda=lsda,
                table=table.hex(), rows=landing_rows(table, end-start), sha256=digest(func(image, start)))


def xrefs(image):
    """Exhaustive direct E8/E9 prefilter and GOT CALL/JMP prefilter, then caller decoding."""
    section, = [s for s in image.sections if s["name"] == ".text"]
    low = section["address"]
    code = image.read(low, section["size"], ".text")
    targets = {v[0]: k for k, v in CASES.items()}
    pointers = {at: value for at, value in image.relative.items() if value in targets}
    require(pointers == {SLOT: CASES["parse"][0]}, "GOT ownership")
    starts, dec = sorted(image.fdes), Cs(CS_ARCH_X86, CS_MODE_64)
    result, decoded = {k: {} for k in CASES}, {}
    for m in re.finditer(b"\xe8|\xe9|(?=\xff[\x15\x25])", code[:-4]):
        off = m.start()
        field = off + (2 if code[off] == 0xff else 1)
        addr = low+field+4+word(code, field)
        if field == off+2:
            addr = pointers.get(addr)
        if addr not in targets:
            continue
        pc = low+off
        parent = starts[bisect.bisect_right(starts, pc)-1]
        if parent not in decoded:
            body = func(image, parent)
            decoded[parent] = {pos: (n, op) for pos, n, op, _ in dec.disasm_lite(body, parent)}
            require(sum(n for n, _ in decoded[parent].values()) == len(body), "caller disassembly")
        require(decoded[parent].get(pc) == (field+4-off, "call"), "call instruction")
        record = result[targets[addr]].setdefault(hex(parent), dict(sha256=digest(func(image, parent)), sites=[]))
        record["sites"].append(pc)
    require([sum(len(x["sites"]) for x in result[k].values()) for k in CASES] == [3, 14, 26], "xref counts")
    for r in ROUTES:
        require(result["parse"][hex(r)]["sites"] == [r+0x1bb], "approve route")
        route(func(image, r), r)
    for name, pair in FLUSH.items():
        offsets = (0x50d, 0x58d) if name == "perp" else (0x669, 0x6de)
        for parent in pair:
            require(result[name][hex(parent)]["sites"] == [parent+i for i in offsets], "paired clones")
    return result


def route(body, start):
    require(len(body) == 1110 and body[0xfc:0x104].hex() == "488b56104883fa64" and
            body[0x104:0x106] == b"\x0f\x86" and 0x10a+word(body, 0x106) == 0x18a and
            body[0x18a:0x18f] == b"\x48\x85\xd2\x0f\x84" and 0x193+word(body, 0x18f) == 0x3b and
            body[0x1bb:0x1bd] == b"\xff\x15" and start+0x1c1+word(body, 0x1bd) == SLOT and
            body[0x1c6:0x1cb] == b"\x3d\xa2\x01\x00\x00", "empty bypass and 100-byte length limit")


def parser(code, image, model):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = list(decoder.disasm(code, CASES["parse"][0]))
    require(sum(i.size for i in ins) == len(code), "whole parser disassembly")
    refs = [i for i in ins if i.mnemonic == "call" or "rip" in i.op_str]
    require(len(refs) == len(model["fields"]) == 33 and sum(i.mnemonic == "call" for i in refs) == 27,
            "parser references")
    require(code[0x14:0x19] == b"\x48\x85\xd2\x74\x5c" and
            code[0x75:0x7a] == code[0x29a:0x29f] == b"\x66\xc7\x03\x57\x00", "empty-name rejection")
    result = []
    for inst, f in zip(refs, model["fields"]):
        if "rip" in inst.op_str:
            at = inst.address + inst.size + inst.disp
        else:
            at = inst.operands[0].imm
        if at in LITERALS:
            data = LITERALS[at]
            require(image.read(at, len(data), ".rodata") == data and bytes.fromhex(f["constant"]) == data,
                    "name and time constants")
            kind, symbol = 2, ""
        elif at in POINTERS:
            symbol, dest = POINTERS[at]
            kind = 9
            require((image.imports.get(at) == symbol if dest is None else image.relative[at] == dest), "GOT target")
        else:
            kind, symbol = 4, CALLS[at]
        require(f["kind"] == kind and symbol in f["symbol"], "parser operand role")
        result.append(dict(site=inst.address, dest=at, symbol=symbol))
    return result


def parser_unwind(image, raw, record):
    desc = raw["unwind"]
    cie, fde = bytearray.fromhex(desc["cie"]), bytearray.fromhex(desc["fde"])
    start, _, pos, lsda, _ = CASES["parse"]
    require(len(cie) == 32 and len(fde) == 84 and
            desc["fde_offset"]+4-word(fde, 4) == desc["cie_offset"] and
            (word(fde, 8), word(fde, 17), word(cie, 19)) == (0, 0, 0), "compiler frame record")
    require(image.relative[0x64efa28] == 0x5cad7b0, "personality reference")
    struct.pack_into("<i", cie, 19, 0x64efa28 - CIE - 19)
    struct.pack_into("<ii", fde, 4, pos+4-CIE, start-pos-8)
    struct.pack_into("<i", fde, 17, lsda-pos-17)
    require(fde.hex() == record["fde_bytes"] and cie == image.read(CIE, len(cie), ".eh_frame")
            and raw["lsda"] == record["table"], "complete CIE, FDE and parser LSDA")


def parser_place(image, model):
    """Resolve all fields before reading the code at 0x44b7020."""
    start = CASES["parse"][0]
    out = bytearray.fromhex(model["body"])
    require(len(out) == 1720 and len(model["fields"]) == 33 and digest(out) == model["sha256"], "raw name writer")
    sibling = HERE.parent / "RE-010-i3912-agent-name-trim"
    prior, = json.loads((sibling / "census.json").read_bytes())["windows"]
    require(prior["start"] == 0x44b6f90 and digest(func(image, prior["start"])) == prior["target_body_sha256"]
            and model["helpers"]["trimmed"]["sha256"] == prior["body_sha256"], "independent trim model")
    sites = {"trim_end_matches": 0x44c8486, "spec_from_iter_nested": 0x44c845e,
             "trim_matches": 0x44b6fa1, "is_contained_in": 0x446a918}
    direct_map = {name: direct(image, at) for name, at in sites.items()}
    direct_map["trimmed"] = prior["start"]
    direct_map["_Unwind_Resume"] = direct(image, 0x46afc60+0x689-1)
    require({v: k for k, v in direct_map.items()} == CALLS, "direct references outside parser")
    slots = {}
    for slot, (name, fn) in POINTERS.items():
        pool = image.relative if fn is not None else image.imports
        hits = [at for at, target in pool.items() if target == (fn if fn is not None else name)]
        require(hits == [slot], "unique relocation or import")
        slots[name] = slot
    section, = [s for s in image.sections if s["name"] == ".rodata"]
    data = image.read(section["address"], section["size"], ".rodata")
    tokens = {}
    for addr, value in LITERALS.items():
        combined = b"valid_forevervalid_until" if value.startswith(b"valid_") else value
        require(data.count(combined) == 1, "unique literal or adjacent literal pair")
        tokens[value] = section["address"] + data.index(combined) + combined.index(value)
        require(tokens[value] == addr, "constant identity")
    last, bindings = 0, []
    for f in model["fields"]:
        at, kind = f["offset"], f["kind"]
        require(last <= at <= len(out)-4 and out[at:at+4] == bytes(4) and f["width"] == 4 and
                f["addend"] == -4 and kind in (2, 4, 9), "unplaced disjoint parser relocation")
        if kind == 2:
            key = bytes.fromhex(f["constant"])
            dest = tokens[key]
        else:
            roles = direct_map if kind == 4 else slots
            dest, = [target for name, target in roles.items() if name in f["symbol"]]
        struct.pack_into("<i", out, at, dest + f["addend"] - start - at)
        bindings.append(dest)
        last = at+4
    return bytes(out), bindings


def audit(models, image):
    result = {}
    placed, bindings = parser_place(image, models["parse"])
    for name, (start, end, _, _, extent) in CASES.items():
        record, m = boundaries(image, name), models[name]
        original, target = bytes.fromhex(m["body"]), func(image, start)
        require(len(original) == extent and digest(original) == m["sha256"], "compiler extent")
        last = 0
        for f in m["fields"]:
            at = f["offset"]
            require(f["kind"] in (2, 4, 9) and f["addend"] == -4 and f["width"] == 4 and last <= at <= extent-4
                    and original[at:at+4] == bytes(4), "unplaced compiler fields")
            last = at+4
        src_rows = landing_rows(bytes.fromhex(m["lsda"]), extent)
        if name == "parse":
            parser_unwind(image, m, record)
            proof = parser(target, image, m)
            require([r["dest"] for r in proof] == bindings and placed == target and readers.maps.same(m, target),
                    "full parser placement and fixed-byte equality")
            record["raw_equal"] = sum(a == b for a, b in zip(original, target))
            record["fixed_equal"] = len(target)-4*len(m["fields"])
            require((record["raw_equal"], record["fixed_equal"]) == (1592, 1588), "parser comparison")
        else:
            proof = participants.compare(target, original, start, 288 if name == "perp" else 296,
                                         m["fields"], record["rows"], src_rows)
        result[name] = dict(record, source_length=extent, source_rows=src_rows, proof=proof)
    return dict(target_sha256=SHA, models=models, xrefs=xrefs(image), records=result), placed


def candidate(doc, placed):
    packet = HERE.relative_to(ROOT).as_posix()
    source = "name-placed.bin" if placed else "name-unplaced.bin"
    evidence = packet + "/owners.json"
    start, end = CASES["parse"][:2]
    rec = doc["records"]["parse"]
    kind = "independent witness placement" if placed else "unlinked ELF plus RELA"
    row = dict(id="node115-i3912-approve-agent-name-44b7020", component="action-dispatch", target="node115",
               label="ApproveAgent explicit nonempty name and expiry parser (0x44b7020)", start=start, end=end,
               target_body_sha256=rec["sha256"], source_kind=f"Rust 1.95.0 with chrono 0.4.38, {kind}",
               boundary_basis="Complete node 115 .text FDE and whole STT_FUNC. Equal CIE, FDE and LSDA after placement.",
               source=dict(path=packet+"/"+source, offset=0, length=end-start, encoding="binary",
                           body_sha256=rec["sha256"] if placed else doc["models"]["parse"]["sha256"]),
               evidence=evidence)
    if not placed:
        row["relocations"] = dict(path=evidence, pointer=["models", "parse", "fields"])
    return dict(schema_version=1, windows=[row], evidence_sha256={
        packet+"/"+p: digest((HERE/p).read_bytes()) for p in (source, "owners.json")
    })


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("builds", nargs="*", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--candidates", action="store_true")
    args = ap.parse_args()
    file = HERE / "owners.json"
    if args.builds:
        models = extract(args.builds[0])
        require(all(extract(p) == models for p in args.builds[1:]), "ownership probe drift")
    else:
        models = json.loads(file.read_bytes())["models"]
    doc, placed = audit(models, readers.Image())
    files = {file: encode(doc), HERE/"name-placed.bin": placed,
             HERE/"name-unplaced.bin": bytes.fromhex(models["parse"]["body"])}
    if args.write:
        require(len({p.resolve() for p in args.builds}) == 2, "two clean builds")
        for path, value in files.items():
            path.write_bytes(value)
    require(all(path.read_bytes() == value for path, value in files.items()), "ownership evidence drift")
    if args.candidates:
        for mode, name in ((False, "candidate-name.json"), (True, "asset-name-placed.json")):
            (ROOT/"work"/name).write_bytes(encode(candidate(doc, mode)))
    print(HERE.name, "alternate owners", SHA, "builds", len(args.builds))
    for k, rec in doc["records"].items():
        hits = sum(len(x["sites"]) for x in doc["xrefs"][k].values())
        print(f'{rec["start"]:#x} {k} {hits} calls, target {rec["end"]-rec["start"]}, '
              f'compiler {rec["source_length"]}, {len(models[k]["fields"])} RELAs')
        if k == "parse":
            print("  1592 raw and 1588 fixed bytes, full placement and CIE/FDE/LSDA equal")
            print("  all 33 reference roles agree, explicit empty rejection bypassed by three callers")
        else:
            print(f'  extent mismatch, matching static definitions on {rec["proof"]["normal"]} normal and '
                  f'{rec["proof"]["errors"]} allocation-error paths')


if __name__ == "__main__":
    main()
