"""Bind the typed lookup provider to the validator in a second constrained link."""
import io
import json
import os
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from verify import (BCMP, DISPOSE, FLAGS, HERE, LOOKUP, SHA, VALIDATE, check, dynamic,
                    evidence, u)

PC = 0x446AF70
FIELDS = {
    116: (9, BCMP, "bcmp"), 147: (4, DISPOSE, "4drop17h"),
    195: (2, 0x7D3212, ".rodata."), 202: (2, 0x648C5F8, "rel.ro."),
    209: (2, 0x648B990, "rel.ro."), 223: (9, 0x64DF6A0, "13unwrap_failed"),
    236: (4, DISPOSE, "4drop17h"), 244: (4, 0x63F0A50, "_Unwind_Resume"),
    250: (9, 0x64DF4C0, "16panic_in_cleanup"),
}


def unwind(node, obj, section):
    f = node.frame(PC)
    check(u.cause(obj.frame(section, 0), f) == "equal", "lookup CFI and LSDA")
    va, common, table = f["fde"], f["cie_va"], f["lsda_va"]
    check((va, common, table) == (0x12A4E04, 0x103D604, 0x33A838), "frame addresses")
    sh, first, end, (com, _), base = obj._sites[section, 0]
    frame = bytearray(obj.section(sh)[first:end])
    cie = bytearray(com)
    rels = obj.relocations(sh)
    check(obj.place(rels[first+8]) == (section, 0), "frame code")
    check(struct.unpack_from("<I", frame, 4)[0] == first+4-base, "frame common")
    check(obj.symbol(rels[base+19][1]) == "DW.ref.rust_eh_personality", "personality")
    index, offset = obj.place(rels[first+17])
    check(offset == 0 and len(obj.section(index)) == 36, "lookup LSDA extent")
    lsda = evidence(node, ".gcc_except_table", table, obj.section(index))
    struct.pack_into("<Ii", frame, 4, va+4-common, PC-va-8)
    struct.pack_into("<i", frame, 17, table-va-17)
    struct.pack_into("<i", cie, 19, 0x64EFA28-common-19)
    check(frame == node._record_bytes(va) and cie == node._record_bytes(common), "placed frames")
    return dict(frame=frame.hex(), common=cie.hex(), lsda=lsda)


def provider(node, obj):
    s, = [s for names, s, off, size in obj.functions() if names == ["lookup"] and not off and size == 254]
    body = obj.section(s)
    native = node.body(PC, 254)
    check(node.frame(PC)["range"] == len(body) == 254, "lookup extent")
    rels = obj.relocations(s)
    check(rels.keys() == FIELDS.keys(), "lookup fields")
    placed, records = bytearray(body), []
    for at, (kind, dest, expected) in FIELDS.items():
        typ, index, add = rels[at]
        symbol = obj.symbol(index)
        check((typ, add) == (kind, -4) and expected in symbol and body[at:at+4] == bytes(4), "RELA")
        struct.pack_into("<i", placed, at, dest-PC-at-4)
        records.append(dict(offset=at, kind=kind, addend=add, symbol=symbol, target=dest))
    check(placed == native, "lookup body")
    check(rels[147] == rels[236], "same disposal")
    for pc in (PC-1, PC+1, 0x446B070):
        check(node.body(pc, 254) != placed, "shift or adjacent specialization")
    for at in range(len(body)):
        bad = bytearray(placed)
        bad[at] ^= 1
        check(bad != native, "lookup mutation")
    message, vtable, location = [obj.syms[rels[at][1]][2] for at in (195, 202, 209)]
    literal = evidence(node, ".rodata", 0x7D3212, obj.section(message))
    v = obj.section(vtable)
    check(len(v) == 32 and obj.relocations(vtable).keys() == {0, 24}, "error vtable")
    slots = []
    for at, key in [(0, "drop_in_place"), (24, "Debug$GT$3fmt")]:
        typ, sym, add = obj.relocations(vtable)[at]
        check((typ, add) == (1, 0) and key in obj.symbol(sym), "error vtable reference")
        slots.append(obj.symbol(sym))
    raw_table = evidence(node, ".data.rel.ro", 0x648C5F8, v)
    typ, sym, add = obj.relocations(location)[0]
    check((typ, add) == (1, 0), "Location pointer")
    path = obj.section(obj.syms[sym][2])
    check(path.startswith(b"l1/src/dex_registry/clearinghouses.rs"), "path")
    filename = evidence(node, ".rodata", 0x434C18, path[:37])
    loc = obj.section(location)
    check(len(loc) == 24 and loc[8:16] == struct.pack("<Q", 37), "Location length")
    wanted = struct.pack("<QQII", 0, 37, 11, 29)
    check(loc[:16] == wanted[:16] and loc != wanted, "independent source coordinates")
    target_loc = evidence(node, ".data.rel.ro", 0x648B990, wanted)
    return dict(body=body.hex(), native=native.hex(), raw=sum(x == y for x, y in zip(body, native)),
                relocations=records, unwind=unwind(node, obj, s), literal=literal, vtable=raw_table,
                slots=slots, filename=filename, compiled_location=loc.hex(), native_location=target_loc)


def build(node, tmp):
    for name in ["result.rs", "houses.rs"]:
        (tmp/name).write_bytes((HERE/name).read_bytes())
    src = (HERE/"validate.rs").read_text().split("#[cfg(test)]")[0]
    src = (src[:src.index("#[repr(C, align")]+"mod result; use result::LookupResult;\n"
           +src[src.index("#[repr(C)]"):])
    for place in ("scratch.data", "owned"):
        before = place+".words[0] as u16 == 0x1a2"
        check(src.count(before) == 1, "tag test")
        src = src.replace(before, "matches!("+place+", LookupResult::Found(_))")
    (tmp/"validate.rs").write_text(src)
    subprocess.run([*FLAGS, "-Cllvm-args=-tail-dup-size=1", "validate.rs"], cwd=tmp, check=True,
                   env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "--emit=obj", "--remap-path-prefix=houses.rs=l1/src/dex_registry/clearinghouses.rs",
                    "houses.rs"], cwd=tmp, check=True)
    path, = tmp.glob("validate.validate.*.rcgu.o")
    caller = u.Object(path.read_bytes())
    s, = [s for names, s, off, size in caller.functions() if names == ["collision"] and not off and size == 553]
    check(caller.section(s) == (HERE/"bodies.bin").read_bytes(), "typed caller")
    typ, sym, add = caller.relocations(s)[85]
    check((typ, caller.symbol(sym), add) == (9, "lookup", -4), "provider reference")
    record = provider(node, u.Object((tmp/"houses.o").read_bytes()))
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"local.ver").write_text("{ local: *; };\n")
    subprocess.run([lld, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
                    "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", HERE/"joint.ld",
                    path.name, "houses.o", "-o", "joint"], cwd=tmp, check=True)
    elf = ELFFile(io.BytesIO((tmp/"joint").read_bytes()))
    dyn = dynamic(elf, {LOOKUP: (8, "", PC), 0x64E6A70: (6, "bcmp", 0)})
    symbols = elf.get_section_by_name(".symtab").get_symbol_by_name("lookup")
    check(len(symbols) == 1 and symbols[0]["st_value"] == PC and symbols[0]["st_size"] == 254, "lookup symbol")
    for name, pc, expected in [(".lookup", PC, bytes.fromhex(record["body"])),
                               (".collision", VALIDATE, caller.section(s))]:
        section = elf.get_section_by_name(name)
        linked = section.data()
        check(section["sh_addr"] == pc and len(linked) == len(expected), "joint layout")
        sites = {r["r_offset"]-pc: (r["r_info_type"], r["r_addend"])
                 for r in elf.get_section_by_name(".rela"+name).iter_relocations()}
        want = FIELDS if pc == PC else caller.relocations(s)
        check(sites == {at: (r[0], -4) for at, r in want.items()}, "link fields")
        masked = bytearray(linked)
        for off in sites:
            masked[off:off+4] = bytes(4)
        check(masked == expected, "link outside fields")
        record[name] = linked.hex()
    linked = bytes.fromhex(record[".collision"])
    check(VALIDATE+89+struct.unpack_from("<i", linked, 85)[0] == LOOKUP, "GOT load")
    check(VALIDATE+501+struct.unpack_from("<i", linked, 497)[0] == 0x64E6A70, "bcmp")
    native = node.body(VALIDATE, 553)
    check(linked[:497] == native[:497] and linked[501:] == native[501:], "caller outside bcmp")
    record.update(linked_slots=dyn, linked_caller_equal=sum(a == b for a, b in zip(linked, native)))
    return record


def main():
    node = u.load_target()
    check(sha256(node.data).hexdigest() == SHA, "target")
    elf = ELFFile(io.BytesIO(node.data))
    slots = dynamic(elf, {LOOKUP: (8, "", PC), BCMP: (6, "bcmp", 0), 0x648C5F8: (8, "", DISPOSE),
                          0x648C610: (8, "", 0x46EF6D0), 0x648B990: (8, "", 0x434C18),
                          0x64DF6A0: (8, "", 0x1680C30), 0x64DF4C0: (8, "", 0x1680CAB),
                          0x64EFA28: (8, "", 0x5CAD7B0)})
    plt = elf.get_section_by_name(".rela.plt")
    sym = elf.get_section(plt["sh_link"])
    check([sym.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
           if r["r_offset"] == 0x64EE178] == ["_Unwind_Resume"], "resume")
    evidence(node, ".plt", 0x63F0A50, bytes.fromhex("ff2522d70f00"))
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        result = build(node, Path(a))
        check(result == build(node, Path(b)), "independent rebuild")
    result.update(target=SHA, slots=slots)
    report = json.dumps(result, indent=2, sort_keys=True)+"\n"
    if sys.argv[1:] == ["--write"]:
        (HERE/"joint.json").write_text(report)
    check(report == (HERE/"joint.json").read_text(), "joint evidence")
    print("RE-010 #3924 node #115", SHA)
    print("0x446a8e0 typed caller unchanged, LLD", result["linked_caller_equal"], "of 553")
    print("0x64e6a68 RELATIVE 0x446af70, ET_REL", result["raw"], "placed 254, 9 RELA")
    print("Two builds, FDE 84 CIE 32 LSDA 36, 254 mutations and three wrong starts per build")
    print("Location coordinates differ", struct.unpack_from("<II", bytes.fromhex(result["compiled_location"]), 16))


if __name__ == "__main__":
    main()
