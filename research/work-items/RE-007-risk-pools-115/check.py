#!/usr/bin/env python3
"""RE-007 #3916. Compare two independently compiled bodies with node #115."""
import io
import json
import math
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as uw
import place
from byte_progress import compare, digest, require

P = Path("research/work-items/RE-007-risk-pools-115")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
POOL, ROWS, SCALE, DEBUG = 0x3D4E560, 0x3D5E540, 0x3C4B280, 0x46EF6D0
DROP, RESUME = 0x3D57B80, 0x63F0A50
OPTION, RESULT, CLEANUP = 0x64DF830, 0x64DF6A0, 0x64DF4C0
FORMAT, VTABLE = 0x7BD58A, 0x6479D10
ALLOC_FAIL = b"8error while computing existing token balances total_wei=\xc0\x0e marginal_wei=\xc0\0"
PLAIN_FAIL = b"called `Result::unwrap()` on an `Err` value"
GOT = {
    0x64DFAF8: (0x63EFEC0, "__udivti3"),
    0x64E78E8: (0x434EAA0, "wei..Wei$u20$as$u20$core..fmt..Debug"),
    0x64E0A98: (0x1689420, "3num3impyNtB9_7Display3fmt"),
    0x64DF720: (0x167FA70, "9Formatter3pad"),
    0x64DF6E8: (0x141E3A0, "format_inner"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF6F0: (0x1680500, "3fmt5write"),
    OPTION: (0x1680C10, "option13unwrap_failed"),
    RESULT: (0x1680C30, "result13unwrap_failed"),
    CLEANUP: (0x1680CAB, "panic_in_cleanup"),
}
# Expected ELF addressees in instruction order. Every field is independently
# decoded again, including the ones removed by the relocation comparison.
POOLS = [SCALE, 0x64DFAF8] * 2 + [0x64768D8, OPTION]
for site in (0x6479C50, 0x6479C68, 0x6479CB0, 0x6479C80, 0x6479C98):
    POOLS += [FORMAT, VTABLE, site, RESULT]
    if site == 0x6479C50:
        POOLS += [0x6479CC8, OPTION]
POOLS += [DROP, CLEANUP] * 4 + [DROP, RESUME, CLEANUP]
PREFIX = [0x451210, 0x450170, 0x4590B8, 0x450170, 0x459010, 0x459360, 0x458D58, 0x459090,
          0x64E78E8, 0x444ED0, 0x64DF6E8, DROP, 0x6479C20, OPTION, 0x64DF4A0, RESUME]
CASES = [
    (POOL, "accumulate", 927, POOLS),
    (ROWS, "collect_rows", 727, PREFIX),
    (SCALE, "5scale17h", 140, [0x6476A48, OPTION]),
    (DEBUG, "RiskError$u20$as$u20$core..fmt..Debug", 58, [0x46DD810, 0x43B857, 0x64DF6F0]),
]
WEI = [
    (0x434EAA0, "wei..Wei$u20$as$u20$core..fmt..Debug", 142,
     [0x7CAB5E, 0x46DD7F0, 0x64E0A98, 0x433A2E, 0x64DF6F0, 0x7CAB61]),
    (0x46DD7F0, "wei..Name$u20$as$u20$core..fmt..Display", 19, [0x64DF720]),
]
LOCATIONS = {
    0x64768D8: ("spot_meta", 119, 33, "meta.tokens.get(index)"),
    0x6476A48: ("spot_meta", 1206, 57, "checked(asset)"),
    0x6479CC8: ("spot_clearinghouse/cl_trait", 940, 73, "compute(index, meta, raw, price)"),
    0x6479C20: ("spot_clearinghouse/spot_clearinghouse", 959, 98, "estimate(weight, target, denom)"),
}
for j, (line, col) in enumerate([(995, 61), (1003, 63), (1015, 63), (1023, 63), (1031, 73)]):
    LOCATIONS[0x6479C50 + 24*j] = ("spot_clearinghouse/cl_trait", line, col, "add(p.field(")
DATA = {
    0x451210: struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0),
    0x7CAB5E: b"Wei", 0x7CAB61: b")", 0x433A2E: b"\xc0\x01(\xc0\0",
    0x450170: struct.pack("<dd", 2**52, 2**84),
    0x4590B8: struct.pack("<d", 1.01),
    0x459010: struct.pack("<d", math.inf),
    0x459360: struct.pack("<d", 2**63),
    0x458D58: struct.pack("<d", math.nextafter(2**64, 0)),
    0x459090: struct.pack("<d", 2**64),
    FORMAT: PLAIN_FAIL, 0x444ED0: ALLOC_FAIL, 0x43B857: b"\xc0\0",
}
DIRECT = {0x46DD7F0: "wei..Name$u20$as$u20$core..fmt..Display",
          SCALE: "5scale17h", DROP: "drop_in_place$LT$spot..RiskError",
          RESUME: "_Unwind_Resume", 0x46DD810: "fmt..Display"}
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def data(node, va, n, section=".rodata"):
    sec = node.secs[section]
    off = node._offset(section, va)
    require(off + n <= sec["offset"] + sec["size"], "short read")
    return node.data[off:off+n]


def ptr(node, slot):
    return int(node.slots[slot], 16)


def disasm(code, va):
    seq = list(DIS.disasm(code, va))
    require(sum(i.size for i in seq) == len(code), f"decode at {va:#x}")
    for i in seq:
        print(f"{i.address:08x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}".rstrip())
    return seq


def symbol(obj, idx):
    name, _, sec, begin, _ = obj.syms[idx]
    return obj.text(name) or obj.section_name(sec), sec, begin


def absolute(obj, sec, off):
    k, idx, add = obj.relocations(sec)[off]
    require(k == 1, "object absolute pointer")
    name, i, pos = symbol(obj, idx)
    return name, obj.section(i)[pos+add:]


def binding(node, obj, idx, kind, dst):
    """Tie data to the object section, or a call to its symbol and target slot."""
    name, sec, begin = symbol(obj, idx)
    rec = {"symbol": name, "target": hex(dst)}
    if dst in GOT:
        dest, key = GOT[dst]
        require(kind == 9 and key in name and ptr(node, dst) == dest, "GOT referent")
        rec["got_target"] = hex(dest)
    elif dst in DIRECT:
        require(kind == (2 if dst in (0x46DD810, 0x46DD7F0) else 4) and DIRECT[dst] in name, "call or method")
    else:
        require(kind == 2, "literal type")
        ref = obj.section(sec)[begin:]
        if dst in DATA:
            val = DATA[dst]
            require(ref[:len(val)] == data(node, dst, len(val)) == val, "constant value")
            rec["constant_hex"] = val.hex()
        elif dst == VTABLE:
            names = [absolute(obj, sec, begin+i)[0] for i in (0, 24)]
            require("drop_in_place$LT$spot..RiskError" in names[0] and "fmt..Debug" in names[1],
                    "object vtable")
            require(ref[8:24] == data(node, dst+8, 16, ".data.rel.ro") == struct.pack("<QQ", 112, 16),
                    "size and alignment")
            require((ptr(node, dst), ptr(node, dst+24)) == (DROP, DEBUG), "target vtable")
            rec["object_vtable_symbols"] = names
        else:
            path, line, col, source = LOCATIONS[dst]
            n, l, c = struct.unpack("<QII", data(node, dst+8, 16, ".data.rel.ro"))
            require((l, c) == (line, col) and data(node, ptr(node, dst), n) == f"l1/src/{path}.rs".encode(),
                    "node Location")
            size, row, column = struct.unpack_from("<QII", ref, 8)
            _, filename = absolute(obj, sec, begin)
            require(filename[:size] == str(P/"spot.rs").encode(), "model path")
            stmt = (P/"spot.rs").read_text().splitlines()[row-1]
            require(source in stmt and stmt[column-1:].startswith(("unwrap()", "add(")), "model Location")
            if source == "add(p.field(":
                adds = [i for i, s in enumerate((P/"spot.rs").read_text().splitlines(), 1) if source in s]
                require(row == adds[(dst - 0x6479C50)//24], "addition ordering")
            rec["location"] = [f"{path}.rs:{line}:{col}", f"spot.rs:{row}:{column}"]
    return rec


def matches(built, captured, start, fields, operands):
    if len(built) != len(captured):
        return False
    if not compare(built, captured, fields)["relocation_qualified"]:
        return False
    for rel, addr in zip(fields, operands, strict=True):
        off = rel["offset"]
        if built[off:off+4] != bytes(4):
            return False
        if start + off + 4 + struct.unpack_from("<i", captured, off)[0] != addr:
            return False
    return True


def controls(built, captured, start, fields, operands):
    for role, b in enumerate((built, captured)):
        def accepts(v):
            return matches(v, captured, start, fields, operands) if role == 0 else matches(
                built, v, start, fields, operands)
        require(not accepts(b[:-1]) and not accepts(b + b"\0"), "extent control")
        for j in range(len(b)):
            changed = bytearray(b)
            changed[j] ^= 1
            require(not accepts(changed), "body mutation including masked operands")
    for i in range(len(operands)):
        wrong = operands.copy()
        wrong[i] ^= 1
        require(not matches(built, captured, start, fields, wrong), "referent control")
    print("rejected two-sided one-bit edits", 2*len(built), "extents 4 wrong referents", len(operands))


def frame_match(obj, sec, begin, node, va):
    left, right = obj.frame(sec, begin), node.frame(va)
    require(uw.cause(left, right) == "equal" and left["sites"] == right["sites"]
            and left["filters"] == right["filters"], "unwind comparison")
    record = {k: v.hex() if isinstance(v, bytes) else v for k, v in right.items()}
    print("CFI and normalized unwind", json.dumps(record, sort_keys=True))
    for key in ("cie", "cfa", "lsda"):
        if left[key]:
            broken = dict(left)
            broken[key] = bytes([left[key][0] ^ 1]) + left[key][1:]
            require(key in uw.differences(broken, right), "unwind corruption")
    return record


def function(node, obj, va, key, n, expected):
    (names, sec, begin, size), = [r for r in obj.functions() if any(key in k for k in r[0])]
    require(size == n == node.frame(va)["range"], "complete STT_FUNC / FDE")
    built, masks = obj.body(sec, begin, size)
    captured = node.body(va, n)
    print(f"\n{va:#x} file {node._offset('.text', va):#x}", names, n)
    print("source", digest(built), built.hex())
    print("target", digest(captured), captured.hex())
    ins = disasm(captured, va)
    decoded = {}
    for i in ins:
        if any(x.type == cs.CS_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP for x in i.operands):
            require(i.disp_offset+4 == i.size and i.disp == struct.unpack("<i", i.bytes[-4:])[0], "RIP field")
            decoded[i.address-va+i.disp_offset] = i.address+i.size+i.disp
        elif i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_MEM:
            require(i.address == 0x434EB23 and i.bytes == b"\xff\x53\x18", "Wei suffix writer")
        elif i.mnemonic == "call":
            require(i.imm_size == 4 and i.imm_offset+4 == i.size, "direct field")
            decoded[i.address-va+i.imm_offset] = i.operands[0].imm
        elif i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].imm in {x.address for x in ins}, "internal branch")
    require(list(decoded.values()) == expected and list(masks) == [(off, 4) for off in decoded],
            "instruction operands versus object RELA")
    fields, links = [], []
    for pos, dst in decoded.items():
        kind, idx, add = obj.relocations(sec)[begin+pos]
        require(add == -4, "addend")
        fields.append(dict(offset=pos, width=4, kind=kind, addend=add))
        links.append(dict(offset=pos, **binding(node, obj, idx, kind, dst)))
        print("RELA", pos, kind, add, links[-1])
    require(matches(built, captured, va, fields, expected), "qualified comparison")
    metrics = compare(built, captured, fields)
    print("raw comparison", json.dumps(metrics, sort_keys=True))
    controls(built, captured, va, fields, expected)
    frame = frame_match(obj, sec, begin, node, va)
    rec = dict(start=va, end=va+n, file_offset=node._offset(".text", va), symbol=names[0],
               instructions=len(ins), target_body_sha256=digest(captured),
               source_body_sha256=digest(built), relocations=fields, operands=links, unwind=frame,
               comparison=metrics)
    return rec, built


def graph(node):
    """Owner, cleanup, erased Debug and jump table probes. All coordinates are ELF VAs."""
    for start, size, site, callee, lo, hi in (
        (0x3C0C8B0, 4670, 0x3C0D3C8, POOL, 0x3C0D398, 0x3C0D3EF),
        (0x3C0E500, 4205, 0x3C0ED32, POOL, 0x3C0ED09, 0x3C0ED3F),
        (0x3BFD3C0, 1916, 0x3BFD4D6, ROWS, 0x3BFD441, 0x3BFD504),
    ):
        require(node.frame(start)["range"] == size and start <= lo <= site < hi <= start+size, "caller FDE")
        code = node.body(start, size)
        decoded = list(DIS.disasm(code, start))
        require(lo in {i.address for i in decoded} and site in {i.address for i in decoded}, "caller boundary")
        require(node.body(site, 5) == b"\xe8" + struct.pack("<i", callee-site-5), "caller target")
        print("caller", hex(start), size, digest(code))
        disasm(node.body(lo, hi-lo), lo)
    disasm(node.body(0x3BFD6F5, 0x3BFD781-0x3BFD6F5), 0x3BFD6F5)
    require(node.body(0x3BFD45B, 7) == bytes.fromhex("66c7442440a201") and
            node.body(0x3BFD4E6, 6) == bytes.fromhex("0f8509020000"), "residual before prefix")
    require(rip(node, 0x3BFD77B, 6) == 0x64DF4A0, "discard failed prefix")
    require(node.body(0x3C0ED2A, 5) == bytes.fromhex("b901000000"), "ask polarity")
    require(rip(node, 0x46DD813, 6) == 0x64E28A0 and ptr(node, 0x64E28A0) == 0x46EF710,
            "Display jump")
    require(rip(node, 0x46EF717, 7) == 0x7D8C1C, "formatter table")
    require(rip(node, 0x3D57B9D, 7) == 0x7BCA70 and rip(node, 0x3D57BD0, 7) == 0x7BCCE0, "drop tables")
    for start, stop in [(0x46DD810, 0x46DD819), (0x46EF710, 0x46EF727), (DROP, 0x3D57BAD),
                        (0x3D57BBB, 0x3D57BE0)]:
        disasm(node.body(start, stop-start), start)
    for tag, display, msg, text, base, first, drop, n in (
        (0xC3, 0x46EFC3A, 0x454B20, b"Add result error", 0x7BCA70, 0x3D, 0x3D57D3A, 6),
        (0x109, 0x46F091A, 0x7DD398, b"Could not evenly distribute token balances",
         0x7BCCE0, 0xF0, 0x3D57C59, 30),
    ):
        for table, index, want in [(base, tag-first, drop), (0x7D8C1C, tag, display)]:
            word = data(node, table+4*index, 4)
            require(table+struct.unpack("<i", word)[0] == want, "signed table displacement")
            print(hex(tag), "table", hex(table), "index", index, "word", word.hex(), "entry", hex(want))
        require(rip(node, display+11, 7) == msg and data(node, msg, len(text)) == text,
                "error text")
        require(node.body(display+18, 5) == b"\xba" + struct.pack("<I", len(text)), "error text size")
        print(hex(msg), text)
        disasm(node.body(display, 29), display)
        disasm(node.body(drop, n), drop)
    require(rip(node, 0x3D57C71, 6) == 0x64DF4A0, "drop deallocator")
    require(data(node, 0x46E992, 43) == b"called `Option::unwrap()` on a `None` value" and
            data(node, 0x46E9BD, 36) == b"panic in a destructor during cleanup", "panic data")
    # Resolve the only PLT referent through the associated JUMP_SLOT.
    jmp = data(node, RESUME, 6, ".plt")
    slot = RESUME+6+struct.unpack_from("<i", jmp, 2)[0]
    elf = ELFFile(io.BytesIO(node.data))
    rela, = [k for k in elf.get_section_by_name(".rela.plt").iter_relocations() if k["r_offset"] == slot]
    sym = elf.get_section_by_name(".dynsym").get_symbol(rela["r_info_sym"]).name
    require(jmp[:2] == b"\xff\x25" and rela["r_info_type"] == 7 and sym == "_Unwind_Resume", "PLT")
    print("PLT", hex(RESUME), jmp.hex(), "JUMP_SLOT", hex(slot), sym)


def rip(node, address, width):
    return address + width + struct.unpack("<i", node.body(address+width-4, 4))[0]


def linked(node, image):
    """Bodies behind GOT slots and the error destructor in the independently linked witness."""
    elf = ELFFile(io.BytesIO(image))
    funcs = {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    text = elf.get_section_by_name(".text")
    raw = text.data()
    for va, fragment in [*GOT.values(), (DROP, DIRECT[DROP])]:
        name, = [k for k in funcs if fragment in k]
        sym = funcs[name]
        start = sym["st_value"] - text["sh_addr"]
        body = raw[start:start + sym["st_size"]]
        want = node.body(va, node.frame(va)["range"])
        print("linked helper", name, hex(va), "source", len(body), digest(body),
              "target", len(want), digest(want), "raw equal", body == want)
        if fragment in ("__udivti3", "3fmt5write"):
            require(body == want, "raw helper")
        if fragment == "__udivti3":
            print("division helper", body.hex())
    print("No helper registration. All unequal helper bodies remain open.")


def baseline(node, out, records):
    for name, extent, expected in [
            ("pools", 921, "4785c083d79d21ddcb5730a9a20cef6254a2fe00c425105af0cbfe8c9176eff0"),
            ("prefix", 718, "6b5ad05cc7695750c5433b44544e71a02d8254f940348d75f5fe38ef1ab81b15")]:
        code = (P/"before"/(name+".bin")).read_bytes()
        require(len(code) == extent and digest(code) == expected, "prior measurement")
        print("prior", name, len(code), digest(code), "extent mismatch")
    current = (P.parent/"RE-007-risk-spot-pools"/"bodies.bin").read_bytes()
    require(digest(current) == records[0]["source_body_sha256"], "independent pools object")
    obj = uw.Object((out/"ordinary/spot.o").read_bytes())
    (_, sec, first, n), = [r for r in obj.functions() if "collect_rows" in r[0]]
    prev, fields = obj.body(sec, first, n)
    require(n == 727 and list(fields) == [(r["offset"], 4) for r in records[1]["relocations"]], "ordinary extent")
    result = compare(prev, node.body(ROWS, n), records[1]["relocations"])
    require(result["non_relocation_difference_offsets"] == [23, 25, 26, 27, 29, 30],
            "control expected two reversed loads")
    print("ordinary allocation reads", digest(prev), prev.hex(), result)
    disasm(prev[23:31], 23)


def placed_unwind(source, node, record):
    """Resolve the four pointers in the linked zPLR CIE and FDE."""
    va = record["start"]
    start = source.symbols[record["symbol"]]
    left, right = source.frame(start), node.frame(va)
    require(uw.cause(left, right) == "equal" and not left["types"], "linked unwind")
    lsda = left["lsda"]
    for image, frame in ((source, left), (node, right)):
        require(data(image, frame["lsda_va"], len(lsda), ".gcc_except_table") == lsda, "complete LSDA")
    cie = source._record_bytes(left["cie_va"])
    fde = source._record_bytes(left["fde"])
    require(len(cie) == 32 and len(fde) == 84 and fde[16] == 4, "zPLR sizes")

    def relocate(where, frame, edit=""):
        base, common = frame["fde"], frame["cie_va"]
        meta = where.cies[common]
        require(meta["augmentation"] == "zPLR" and meta["lsda_encoding"] == meta["fde_encoding"] == 27,
                "pcrel sdata4 encoding")
        a, b = bytearray(cie), bytearray(fde)
        struct.pack_into("<i", a, 19, meta["personality_slot"] - (common+19) + (edit == "personality"))
        struct.pack_into("<I", b, 4, base + 4 - common + (edit == "cie"))
        struct.pack_into("<i", b, 8, frame["start"] - (base+8) + (edit == "entry"))
        struct.pack_into("<i", b, 17, frame["lsda_va"] - (base+17) + (edit == "lsda"))
        return bytes(a), bytes(b)

    require(relocate(source, left) == (cie, fde), "linked frame pointers")
    got = relocate(node, right)
    require(got == (node._record_bytes(right["cie_va"]), node._record_bytes(right["fde"])), "placed unwind")
    for field in ("personality", "cie", "entry", "lsda"):
        require(relocate(node, right, field) != got, "unwind pointer shift")
    print("linked CIE/FDE", hex(start), hex(left["cie_va"]), hex(left["fde"]), cie.hex(), fde.hex())
    print("placed CIE/FDE", hex(va), got[0].hex(), got[1].hex(), "raw LSDA", len(lsda), "shift controls 4")
    return dict(cie=got[0].hex(), fde=got[1].hex(), lsda=lsda.hex())


def main():
    require(len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ["--write"]), "usage: check.py DIR [--write]")
    out = Path(sys.argv[1])
    node = uw.load_target()
    require(uw.SHA256 == NODE, "node identity")
    print("RE-007 #3916 static comparison", NODE, "Python", sys.version.split()[0],
          "Capstone", cs.__version__, "pyelftools", elftools.__version__)
    binaries = {}
    for file in ("spot.o", "spot", "wei.o", "libwei.rlib"):
        a = (out/"a"/file).read_bytes()
        require(a == (out/"b"/file).read_bytes(), "two fresh rustc outputs")
        binaries[file] = a
        print("two identical outputs", file, digest(a))
    obj = uw.Object(binaries["spot.o"])
    zones = [(va, n) for va, _, n, _ in CASES[:2]]
    # The resolver gets neither POOLS/PREFIX nor code from the two FDEs.
    placed, anchors = place.place(place.hidden(node, zones), obj, P/"spot.rs", zones)
    image = uw.Image(binaries["spot"])
    graph(node)
    records, bodies, helpers = [], bytearray(), []
    for spec in CASES:
        row, body = function(node, obj, *spec)
        if spec[0] in (POOL, ROWS):
            va, n = zones[len(records)]
            candidate = placed[len(records)]
            metrics = compare(candidate, node.body(va, n), [])
            require(metrics["raw_equal"], "unmasked placed body")
            print("placed comparison", hex(va), metrics)
            row["placed"] = dict(sha256=digest(candidate), offset=len(bodies), comparison=metrics,
                                 unwind=placed_unwind(image, node, row))
            row["source_offset"] = len(bodies)
            bodies.extend(body)
            records.append(row)
        else:
            helpers.append(row)
    wei = uw.Object(binaries["wei.o"])
    for spec in WEI:
        helpers.append(function(node, wei, *spec)[0])
    baseline(node, out, records)
    linked(node, binaries["spot"])
    payload = {"target_sha256": NODE, "component": "risk", "records": records,
               "auxiliary_unregistered": helpers, "outside_sites": anchors}
    for name, blob in [("records.json", (json.dumps(payload, indent=2, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", bytes(bodies)), ("placed.bin", b"".join(placed))]:
        if sys.argv[2:]:
            (P/name).write_bytes(blob)
        require((P/name).read_bytes() == blob, "committed evidence " + name)
        print(name, len(blob), digest(blob))
    print("2/2 complete placed bodies raw equal, 1654/1654 bytes. 55 compiler RELA. No identity gate.")


if __name__ == "__main__":
    main()
