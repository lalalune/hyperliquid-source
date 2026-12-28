"""RE-010 #3924. Compare the label search and its actual std tree iterator."""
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
SITES = {
    FIND: {159: (9, BCMP), 178: (9, BCMP), 276: (4, NEXT)},
    NEXT: {525: (2, 0x646EBD8), 531: (9, UNWRAP), 540: (2, 0x646AA60), 546: (9, UNWRAP)},
}
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
         "-Clto=thin", "-Ccodegen-units=1", "--emit=obj", "-Csave-temps"]
check = u.require


def build(tmp, limit, wide=False):
    src = (HERE/"search.rs").read_text(encoding="utf-8")
    if wide:
        check(src.count("rest: [usize; 7]") == 1, "row probe")
        src = src.replace("rest: [usize; 7]", "rest: [usize; 8]")
    (tmp/"search.rs").write_text(src, encoding="utf-8")
    args = [] if limit is None else [f"-Cllvm-args=-tail-dup-size={limit}"]
    subprocess.run([*FLAGS, *args, "search.rs"], cwd=tmp, check=True)
    path, = tmp.glob("search.search.*.rcgu.o")
    obj = u.Object(path.read_bytes())
    funcs = {}
    for names, s, offset, size in obj.functions():
        if names == ["find_name"]:
            pc = FIND
        elif "btree" in names[0] and "4next" in names[0]:
            pc = NEXT
        else:
            continue
        check(not offset and pc not in funcs and len(obj.section(s)) == size, "complete symbol")
        funcs[pc] = s
    check(funcs.keys() == SITES.keys(), "function pair")
    if limit is None or wide:
        return obj, funcs, None
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"local.ver").write_text("{ local: *; };\n", encoding="utf-8")
    subprocess.run([lld, "-flavor", "gnu", "--gc-sections", "--emit-relocs", "--no-relax",
                    "-shared", "--version-script=local.ver", "-Bsymbolic", "-T", HERE/"pair.ld",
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
    else:
        check((va, common, table) == (0xE07E2C, 0xCA6ED8, None), "search frame")
    check(fde == node._record_bytes(va) and cie == node._record_bytes(common), "placed unwind")
    return dict(fde=va, cie=common, frame=fde.hex(), common=cie.hex(), exception=lsda)


def compare(node, tmp):
    obj, funcs, linked = build(tmp, 1)
    imports = [obj.symbol(i) for typ, i, _ in obj.relocations(funcs[NEXT]).values() if typ == 9]
    check(len(set(imports)) == 1, "tree panic import")
    dyn = dynamic(linked, {0x64DF9F0: (6, imports[0], 0), BCMP: (6, "bcmp", 0), 0x646EBD8: (8, "", PATH),
                           0x646AA60: (8, "", PATH)})
    data = {}
    for name, addr, length in [(".start", 0x646EBD8, 24), (".end", 0x646AA60, 24), (".path", PATH, 96)]:
        sec = linked.get_section_by_name(name)
        check(sec["sh_addr"] == addr and sec["sh_size"] == length, "linked data")
        data[addr] = evidence(node, ".rodata" if addr == PATH else ".data.rel.ro", addr, sec.data())
    rows = []
    for pc, name, size in [(FIND, ".find", 337), (NEXT, ".next", 552)]:
        s = funcs[pc]
        body, rels = obj.section(s), obj.relocations(s)
        native = node.body(pc, size)
        sec = linked.get_section_by_name(name)
        actual = sec.data()
        check(node.frame(pc)["range"] == len(body) == len(actual) == size, "FDE bounds")
        check(sec["sh_addr"] == pc and SITES[pc].keys() == rels.keys(), "placement")
        placed, records = bytearray(body), []
        for at, (kind, dest) in SITES[pc].items():
            typ, sym, add = rels[at]
            label = obj.symbol(sym)
            _, _, section, val, _ = obj.syms[sym]
            check((typ, add, val) == (kind, -4, 0) and body[at:at+4] == bytes(4), "RELA")
            if kind == 9:
                check(label == "bcmp" if dest == BCMP else label.endswith("13unwrap_failed"), "import")
            elif kind == 4:
                check(section == funcs[NEXT] and "4next" in label, "tree edge")
            else:
                check(obj.section(section).hex() == data[dest], "panic Location")
            struct.pack_into("<i", placed, at, dest+add-pc-at)
            linked_dest = pc+at+4+struct.unpack_from("<i", actual, at)[0]
            check(linked_dest == (0x64DF9F0 if dest == UNWRAP else dest), "LLD field")
            records.append(dict(offset=at, width=4, type=kind, addend=-4, symbol=label, destination=dest))
        check(placed == native and (actual == native) == (pc == FIND), "body comparison")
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
    return dict(records=rows, data=data, linked_dynamic=dyn)


def main():
    node = u.load_target()
    check(sha256(node.data).hexdigest() == SHA, "input")
    bindings = {BCMP: (6, "bcmp", 0), 0x646EBD8: (8, "", PATH), 0x646AA60: (8, "", PATH),
                UNWRAP: (8, "", 0x1680C10), 0x64EFA28: (8, "", 0x5CAD7B0),
                0x64E7D18: (8, "", 0x446A8E0)}
    dyn = dynamic(ELFFile(io.BytesIO(node.data)), bindings)
    check(node.frame(0x2C55890)["range"] == 395 and node.frame(0x446A8E0)["range"] == 553, "callers")
    first, second = node.body(0x2C558E2, 6), node.body(0x446AA97, 5)
    check(first == b"\xff\x15"+struct.pack("<i", 0x64E7D18-0x2C558E8), "label")
    check(second == b"\xe8"+struct.pack("<i", FIND-0x446AA9C), "search")
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        doc = compare(node, Path(a))
        check(compare(node, Path(b)) == doc, "two builds")
    with TemporaryDirectory(dir="work") as tmp:
        obj, funcs, _ = build(Path(tmp), None)
        negative = obj.section(funcs[FIND])
        check(len(negative) == 350, "default tail duplication")
    with TemporaryDirectory(dir="work") as tmp:
        obj, funcs, _ = build(Path(tmp), 1, wide=True)
        s = funcs[FIND]
        wide, fields = obj.body(s, 0, len(obj.section(s)))
        good = bytes.fromhex(doc["records"][0]["object"])
        changes = [(i, a, b) for i, (a, b) in enumerate(zip(good, wide, strict=True)) if a != b]
        check(changes == [(i, 104, 112) for i in (62, 136, 247)], "stride changes")
        check(not u.same_code(wide, fields, node.body(FIND, 337)), "wrong stride")
    doc.update(stride112=wide.hex(), target=SHA, callers=[first.hex(), second.hex()], target_dynamic=dyn, default=negative.hex())
    report = json.dumps(doc, indent=2)+"\n"
    body = bytes.fromhex(doc["records"][0]["linked"])
    if sys.argv[1:] == ["--write"]:
        (HERE/"census.json").write_text(report, encoding="utf-8")
        (HERE/"bodies.bin").write_bytes(body)
    check(report == (HERE/"census.json").read_text(encoding="utf-8") and body == (HERE/"bodies.bin").read_bytes(), "report")
    print("RE-010 #3924 node #115", SHA)
    for row in doc["records"]:
        print(hex(row["start"]), "ET_REL", row["raw"], "LLD", row["linked_equal"],
              "placed", row["end"]-row["start"], "RELA", len(row["relocations"]))
    print("Stride 112 length", len(wide))
    print("Two builds, 889 byte and 7 destination controls each. Default search length", len(negative))


if __name__ == "__main__":
    main()
