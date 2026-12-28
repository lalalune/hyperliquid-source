"""RE-010 #3924. Joint label validator, search and std iterator comparison."""
import os
import io
import json
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIND, NEXT = 0x37C1A00, 0x37C4200
BCMP, UNWRAP, PATH = 0x64DF9F8, 0x64DF830, 0x43A956
VALIDATE, LOOKUP, SPOT = 0x446A8E0, 0x64E6A68, 0x45A090
CONTAINS, DISPOSE = 0x43CD5B0, 0x44E0810
LINK_GOT = {LOOKUP: 0x64DF9F0, UNWRAP: 0x64DF9E8}
SITES = {
    VALIDATE: {41: (2, SPOT), 57: (4, CONTAINS), 85: (9, LOOKUP), 218: (4, DISPOSE),
               440: (4, FIND), 497: (9, BCMP)},
    FIND: {159: (9, BCMP), 178: (9, BCMP), 276: (4, NEXT)},
    NEXT: {525: (2, 0x646EBD8), 531: (9, UNWRAP), 540: (2, 0x646AA60), 546: (9, UNWRAP)},
}
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
         "-Clto=thin", "-Ccodegen-units=1", "--emit=obj", "-Csave-temps"]
check = u.require


def build(tmp, limit, wide=False, pattern=False):
    src = (HERE/"validate.rs").read_text(encoding="utf-8")
    if pattern:
        src = src.replace("feature(linkage)", "feature(linkage, pattern)")
        src = src.replace('contains("spot", name)', 'name.contains("spot")')
        src = src.replace("contains as *const ()", "<&str as std::str::pattern::Pattern>::is_contained_in as *const ()")
        src = src.replace("    fn foreign_contains(needle: &str, haystack: &str) -> bool;", "")
        lo = src.index("#[inline(never)]\nunsafe fn contains")
        hi = src.index("#[inline(never)]\nunsafe fn dispose")
        src = src[:lo]+src[hi:]
    if wide:
        check(src.count("rest: [usize; 7]") == 1, "row probe")
        src = src.replace("rest: [usize; 7]", "rest: [usize; 8]")
    (tmp/"validate.rs").write_text(src, encoding="utf-8")
    args = [] if limit is None else [f"-Cllvm-args=-tail-dup-size={limit}"]
    subprocess.run([*FLAGS, *args, "validate.rs"], cwd=tmp, check=True, env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
    path, = tmp.glob("validate.validate.*.rcgu.o")
    obj = u.Object(path.read_bytes())
    funcs = {}
    for names, s, offset, size in obj.functions():
        if names == ["collision"]:
            pc = VALIDATE
        elif names == ["find_name"]:
            pc = FIND
        elif "btree" in names[0] and "4next" in names[0]:
            pc = NEXT
        else:
            continue
        check(not offset and pc not in funcs and len(obj.section(s)) == size, "complete symbol")
        funcs[pc] = s
    check(funcs.keys() == SITES.keys(), "three functions")
    if limit is None or wide or pattern:
        return obj, funcs, None
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"local.ver").write_text("{ local: *; };\n", encoding="utf-8")
    subprocess.run([lld, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
                    "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", HERE/"group.ld",
                    path.name, "-o", "pair"], cwd=tmp, check=True)
    return obj, funcs, ELFFile(io.BytesIO((tmp/"pair").read_bytes()))


def dynamic(elf, expected):
    rel = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rel["sh_link"])
    rows = {}
    for off, info, add in struct.iter_unpack("<QQq", rel.data()):
        if off in expected:
            index = info >> 32
            key = symbols.get_symbol(index).name if index else ""
            check(off not in rows and (info & 0xffffffff, key, add) == expected[off], "dynamic binding")
            rows[off] = struct.pack("<QQq", off, info, add).hex()
    check(rows.keys() == expected.keys(), "missing dynamic record")
    return rows


def evidence(node, section, addr, blob):
    off = node._offset(section, addr)
    check(blob and blob == node.data[off:off+len(blob)], section)
    return blob.hex()


def frames(node, obj, s, pc):
    target = node.frame(pc)
    check(u.cause(obj.frame(s, 0), target) == "equal", "CFI or LSDA")
    va, common, table = target["fde"], target["cie_va"], target["lsda_va"]
    sh, first, end, (com, _), base = obj._sites[s, 0]
    fde = bytearray(obj.section(sh)[first:end])
    cie = bytearray(com)
    rels = obj.relocations(sh)
    check(obj.place(rels[first+8]) == (s, 0), "frame function")
    check(struct.unpack_from("<I", fde, 4)[0] == first+4-base, "CIE reference")
    struct.pack_into("<Ii", fde, 4, va+4-common, pc-va-8)
    lsda = None
    if pc == NEXT:
        check((va, common, table) == (0x1213B7C, 0x103D604, 0x2CACA0), "tree frame")
        check(obj.symbol(rels[base+19][1]) == "DW.ref.rust_eh_personality", "personality")
        sec, offset = obj.place(rels[first+17])
        check(not offset and len(obj.section(sec)) == 16, "exception section")
        lsda = evidence(node, ".gcc_except_table", table, obj.section(sec))
        struct.pack_into("<i", fde, 17, table-va-17)
        struct.pack_into("<i", cie, 19, 0x64EFA28-common-19)
    elif pc == VALIDATE:
        check((va, common, table) == (0xEBBFE8, 0xCA6ED8, None), "validator frame")
    else:
        check((va, common, table) == (0xE07E2C, 0xCA6ED8, None), "search frame")
    check(fde == node._record_bytes(va) and cie == node._record_bytes(common), "placed unwind")
    return dict(fde=va, cie=common, frame=fde.hex(), common=cie.hex(), exception=lsda)


def compare(node, tmp):
    obj, funcs, linked = build(tmp, 1)
    imports = [obj.symbol(i) for typ, i, _ in obj.relocations(funcs[NEXT]).values() if typ == 9]
    check(len(set(imports)) == 1, "tree panic import")
    dyn = dynamic(linked, {0x64DF9D8: (6, "foreign_dispose", 0),
                           0x64DF9E0: (6, "foreign_contains", 0),
                           LINK_GOT[LOOKUP]: (6, "lookup", 0),
                           LINK_GOT[UNWRAP]: (6, imports[0], 0), BCMP: (6, "bcmp", 0), 0x646EBD8: (8, "", PATH),
                           0x646AA60: (8, "", PATH)})
    data = {}
    for name, addr, length in [(".spot", SPOT, 4), (".start", 0x646EBD8, 24), (".end", 0x646AA60, 24), (".path", PATH, 96)]:
        sec = linked.get_section_by_name(name)
        check(sec["sh_addr"] == addr and sec["sh_size"] == length, "linked data")
        data[addr] = evidence(node, ".rodata" if addr in (PATH, SPOT) else ".data.rel.ro", addr, sec.data())
    rows = []
    for pc, name, size in [(VALIDATE, ".collision", 553), (FIND, ".find", 337), (NEXT, ".next", 552)]:
        s = funcs[pc]
        body, rels = obj.section(s), obj.relocations(s)
        native = node.body(pc, size)
        sec = linked.get_section_by_name(name)
        actual = sec.data()
        check(node.frame(pc)["range"] == len(body) == len(actual) == size, "FDE bounds")
        check(sec["sh_addr"] == pc and SITES[pc].keys() == rels.keys(), "placement")
        placed, records = bytearray(body), []
        linked_relas = [(r["r_offset"]-pc, r["r_info_type"], r["r_addend"])
                        for r in linked.get_section_by_name(".rela"+name).iter_relocations()]
        check(linked_relas == [(at, typ, -4) for at, (typ, _) in SITES[pc].items()], "LLD RELA")
        full_link = bytearray(body)
        for at, (kind, dest) in SITES[pc].items():
            typ, sym, add = rels[at]
            label = obj.symbol(sym)
            _, _, section, val, _ = obj.syms[sym]
            check((typ, add, val) == (kind, -4, 0) and body[at:at+4] == bytes(4), "RELA")
            if kind == 9:
                check(label.endswith("13unwrap_failed") if dest == UNWRAP else
                      label == {LOOKUP: "lookup", BCMP: "bcmp"}[dest], "import")
            elif kind == 4:
                if dest == NEXT:
                    check(section == funcs[NEXT] and "4next" in label, "tree edge")
                elif dest == FIND:
                    check(section == funcs[FIND] and label == "find_name", "search edge")
                else:
                    suffix = "8contains" if dest == CONTAINS else "7dispose"
                    check(label.endswith(suffix), "direct helper")
                    boundary = linked.get_section_by_name(".contains" if dest == CONTAINS else ".dispose")
                    check(boundary["sh_addr"] == dest and boundary["sh_size"] == 6, "helper boundary")
            else:
                check(obj.section(section).hex() == data[dest], "panic Location")
            struct.pack_into("<i", placed, at, dest+add-pc-at)
            linked_dest = pc+at+4+struct.unpack_from("<i", actual, at)[0]
            check(linked_dest == LINK_GOT.get(dest, dest), "LLD field")
            struct.pack_into("<i", full_link, at, linked_dest+add-pc-at)
            records.append(dict(offset=at, width=4, type=kind, addend=-4, symbol=label, destination=dest))
        check(actual == full_link, "LLD changed bytes outside RELA")
        check(placed == native and (actual == native) == (pc == FIND), "body comparison")
        check(len(native) == size and placed != native[:-1] and placed != native+b"\0", "extent")
        for i in range(size):
            bad = bytearray(native)
            bad[i] ^= 1
            check(bad != placed, "corrupt body")
        for at in rels:
            bad = bytearray(placed)
            struct.pack_into("<i", bad, at, SITES[pc][at][1]-pc-at+4)
            check(bad != native, "wrong slot")
        rows.append(dict(start=pc, end=pc+size, object=body.hex(), linked=actual.hex(),
                         native=native.hex(), relocations=records, unwind=frames(node, obj, s, pc),
                         raw=sum(x == y for x, y in zip(body, native)),
                         linked_equal=sum(x == y for x, y in zip(actual, native))))
    rows[0]["source_offset"] = 0
    rows[0]["source_body_sha256"] = sha256(bytes.fromhex(rows[0]["object"])).hexdigest()
    return dict(records=rows, data=data, linked_dynamic=dyn)


def main():
    node = u.load_target()
    check(sha256(node.data).hexdigest() == SHA, "input")
    bindings = {BCMP: (6, "bcmp", 0), 0x646EBD8: (8, "", PATH), 0x646AA60: (8, "", PATH),
                UNWRAP: (8, "", 0x1680C10), 0x64EFA28: (8, "", 0x5CAD7B0),
                0x64E7D18: (8, "", VALIDATE), LOOKUP: (8, "", 0x446AF70)}
    dyn = dynamic(ELFFile(io.BytesIO(node.data)), bindings)
    callers = []
    for pc, size, site in [(0x2C55890, 395, 0x2C558E2), (0x2C5F370, 735, 0x2C5F515),
                           (0x4469DE0, 2681, 0x446A3B2)]:
        check(node.frame(pc)["range"] == size and pc <= site <= pc+size-6, "caller FDE")
        b = node.body(site, 6)
        check(b == b"\xff\x15"+struct.pack("<i", 0x64E7D18-site-6), "validator GOT")
        callers.append(dict(pc=pc, size=size, call=site, raw=b.hex()))
    for pc, length in [(CONTAINS, 2437), (DISPOSE, 842), (0x446AF70, 254)]:
        check(node.frame(pc)["range"] == length, "helper extent")
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        doc = compare(node, Path(a))
        check(compare(node, Path(b)) == doc, "two builds")
    with TemporaryDirectory(dir="work") as tmp:
        obj, funcs, _ = build(Path(tmp), None)
        negative = obj.section(funcs[FIND])
        check(len(negative) == 350, "default tail duplication")
    with TemporaryDirectory(dir="work") as tmp:
        obj, funcs, _ = build(Path(tmp), 1, wide=True)
        changed = []
        for row in doc["records"][:2]:
            pc = row["start"]
            s = funcs[pc]
            wide, fields = obj.body(s, 0, len(obj.section(s)))
            good = bytes.fromhex(row["object"])
            changes = [(i, x, y) for i, (x, y) in enumerate(zip(good, wide, strict=True)) if x != y]
            expected = (353, 360, 367) if pc == VALIDATE else (62, 136, 247)
            check(changes == [(i, 104, 112) for i in expected], str(changes))
            check(not u.same_code(wide, fields, node.body(pc, len(good))), "wrong stride")
            changed.append(wide.hex())
    with TemporaryDirectory(dir="work") as tmp:
        obj, funcs, _ = build(Path(tmp), 1, pattern=True)
        s = funcs[VALIDATE]
        real = obj.section(s)
        check(real.hex() == doc["records"][0]["object"], "str::contains changed caller")
        typ, sym, add = obj.relocations(s)[57]
        name = obj.symbol(sym)
        _, _, section, offset, _ = obj.syms[sym]
        check((typ, add, offset) == (4, -4, 0) and name.endswith("15is_contained_in"), "Pattern binding")
        helper = obj.section(section)
        check(len(helper) == 2245, "Pattern extent mismatch")
        doc["pattern"] = dict(caller=real.hex(), symbol=name, helper=helper.hex(), native_length=2437)
    doc.update(stride112=changed, target=SHA, callers=callers, target_dynamic=dyn, default=negative.hex())
    report = json.dumps(doc, indent=2)+"\n"
    body = bytes.fromhex(doc["records"][0]["object"])
    if sys.argv[1:] == ["--write"]:
        (HERE/"census.json").write_text(report, encoding="utf-8")
        (HERE/"bodies.bin").write_bytes(body)
    check(report == (HERE/"census.json").read_text(encoding="utf-8") and body == (HERE/"bodies.bin").read_bytes(), "report")
    print("RE-010 #3924 node #115", SHA)
    for row in doc["records"]:
        print(hex(row["start"]), "ET_REL", row["raw"], "LLD", row["linked_equal"],
              "placed", row["end"]-row["start"], "RELA", len(row["relocations"]))
    print("str::contains identical caller, is_contained_in extent", len(helper), "vs 2437")
    print("Stride 112 changes three multipliers and three cursor advances")
    print("Two builds, 1442 byte and 13 destination controls each. Default search length", len(negative))


if __name__ == "__main__":
    main()
