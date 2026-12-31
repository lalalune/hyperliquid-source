"""RE-009. Cross-check six existing #115 Visit descriptors against independently typed rows."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKET = Path("research/work-items") / HERE.name
BASE = ROOT / "research/work-items"
COMMON = BASE / "RE-009-node115-abci-locus-enum-map"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, compare_data, digest as sha, loads_evidence, require

# Keep the retained-data check usable without the native disassembler or
# the compiler. Only the full two-build replay imports check_array.
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/fp-abci-visit-descriptors.json"
LAYOUT = "research/work-items/RE-009-node115-abci-visit-descriptors/"
# Registered layout evidence at 6ee2faf6a2b574824d7c5a9752e6321c7ac8287b.
PINS = {
    SHARD: "9bb5144d14e5421ddeb61b33f62e5c996a10cbc52aa8af2bae4345e2975d6d49",
    LAYOUT + "candidates.json": "fe2558227423dbde1fb69839672aa1b0c0476a67790834ece48f379534de469d",
    LAYOUT + "model.bin": "af687c9ce5052a329f26cce571e99bec3a1798636227acdf2fbca17dbbac7bcb",
    LAYOUT + "model.json": "32f03aa2c7d5ad1418e42117350a3508553f24b17881ac3f7644a32deb2f8707",
    LAYOUT + "crate/src/lib.rs": "1f5488ca101ff27aef3209174bd24439e5a8fcccda083b0714698d2fe766ba43",
}

TRIPLE = "x86_64-unknown-linux-gnu"
RUSTC = ["rustc", "+1.95.0", "--target=" + TRIPLE, "-Coverflow-checks=true", "-L", "dependency=."]
PROFILE = ["-O", "-Clto=thin", "-Ccodegen-units=8", "--emit=obj",
           "-Cllvm-args=-import-instr-limit=45", "-Cllvm-args=-inline-threshold=225"]
VENDOR = ROOT / "src/node115-l1-block-number-precompile/vendor"
LIBS = [
    ("node115_abci_blake3", ROOT / "src/node115-abci-blake3/src/lib.rs", 2024, []),
    ("root_writers", BASE / "RE-009-node115-abci-low-root-writers/digest.rs", 2024,
     ["--extern", "node115_abci_blake3=libnode115_abci_blake3.rlib"]),
    ("root", COMMON / "root.rs", 2024,
     ["-Ccodegen-units=1", "--extern", "root_writers=libroot_writers.rlib"]),
    ("equivalent", ROOT / "src/node115-risk-spot-hold-reserve/vendor/equivalent-1.0.3/src/lib.rs", 2015, []),
    ("hashbrown", ROOT / "src/node115-transient-rollback-branches/physical/vendor/hashbrown-0.17.2/src/lib.rs",
     2024, []),
    ("indexmap", VENDOR / "indexmap-2.15.0/src/lib.rs", 2024, [
        "--cfg", 'feature="std"', "--extern", "hashbrown=libhashbrown.rlib",
        "--extern", "equivalent=libequivalent.rlib"]),
    ("bytes", VENDOR / "bytes-1.11.1/src/lib.rs", 2021, ["--cfg", 'feature="std"']),
]
# The constructor names are new_<erase>. First use of each field type is
# sufficient for a RIP-relative load, later occurrences reuse the pointer.
# Table, type, erasure, size, drop, visitor, constructor and child IDs.
ROWS = {
    0x647A628: ("TokenInfo", "token_info", 344, 0x3D8E1F0, 0x3D1D470, 0x3D1D3E0, range(1, 14)),
    0x6493458: ("UserState", "user_state", 64, 0, 0x4307310, 0x4307290, range(14, 21)),
    0x6469D00: ("Action75", "action75", 184, 0x36E0A20, 0x4426B20, 0x4426AA0, range(21, 30)),
    0x6477C00: ("Vault", "vault", 184, 0x3D09140, 0x44E6290, 0x44E6200, range(30, 39)),
    0x6484920: ("BookOrder", "book_order", 272, 0x4234100, 0x44EB3E0, 0x44EB360,
                [39, 35, 40, 41, 32, 42, 43, 44]),
    0x647A010: ("Clearinghouse", "clearinghouse", 1296, 0x3D93110, 0x4504270, 0x43D1030,
                [45, 46, 47, 48, 49, 35, 50, 51, 52, 53, 54, 31, 55, 56]),
}
FIELDS = dict(enumerate([
    0x6475B60, 0x64784E0, 0x6478508, 0x6474358, 0x6476F58, 0x6474020, 0x6478530,
    0x6478558, 0x6478580, 0x6475A48, 0x6477228, 0x64785A8, 0x64785D0, 0x64839E0,
    0x6482968, 0x6484A60, 0x6482708, 0x64828A0, 0x6483A08, 0x6484A88, 0x6488480,
    0x64884A8, 0x6488610, 0x6488660, 0x648A220, 0x648A248, 0x6488340, 0x648A270,
    0x6488520, 0x6488430, 0x648C850, 0x64884D0, 0x648C878, 0x648C8A0, 0x64884F8,
    0x648C8C8, 0x648C8F0, 0x648C918, 0x648D178, 0x648D2B8, 0x648D2E0, 0x648D308,
    0x648D330, 0x648D038, 0x648DEE8, 0x648DF10, 0x648DF38, 0x648CDE0, 0x648CD90,
    0x648CB10, 0x648DF60, 0x648CC78, 0x648DF88, 0x648DFB0, 0x648DFD8, 0x648E000,
], 1))
CONSUMERS = {
    0x647A628: (0x3D6B5C0, 0x3D6B631, {
        0x3D6B61B: "imul rbp, rbx, 0x158", 0x3D6B656: "add r13, 0x158"}),
    0x6493458: (0x46A4900, 0x46A4A05, {
        0x46A49F3: "add r13, 0x48", 0x46A4A10: "lea rax, [r13 - 0x40]", 0x46A4A31: "add r13, 0x60"}),
    0x6469D00: (0x3714E60, 0x3715122, {
        0x3714E67: "sub rax, 0x86", 0x3714E72: "cmovae rcx, rax", 0x3715108: "add rdi, 8",
        0x371510C: "mov qword ptr [rsp], 0x4b", 0x3715114: "mov qword ptr [rsp + 8], 0x4b"}),
    0x6477C00: (0x3C64570, 0x3C64722, {
        0x3C646BD: "imul rdi, rcx, 0xd0", 0x3C64789: "lea rax, [r13 + 0xd0]",
        0x3C64795: "lea rbp, [r13 + 0x18]"}),
    0x6484920: (0x4305E80, 0x4305EDB, {
        0x4305E87: "cmp dword ptr [rdi], 2", 0x4305E8A: "jne 0x4305ec5",
        0x4305EC5: "mov qword ptr [rsp], 1", 0x4305ED6: "mov qword ptr [rsp + 0x10], rdi"}),
    0x647A010: (0x3D67690, 0x3D67701, {
        0x3D676EB: "imul rbp, rbx, 0x510", 0x3D67726: "add r13, 0x510"}),
}
MALLOC, FAIL, FREE = 0x64DF480, 0x64DF498, 0x64DF4A0
DROP, RESUME = 0x41C70D0, 0x63F0A50
GOT = {MALLOC: (0x6355830, "malloc"), FAIL: (0x141E264, "12handle_error"), FREE: (0x635DE30, "sdallocx")}
CLEANUP = 0x64DF4C0
GOT[CLEANUP] = (0x1680CAB, "16panic_in_cleanup")
NEXT = "IntoIter$LT$K$C$V$C$A$GT$10dying_next"
TREE = "map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop"
DIRECT = {
    DROP: "drop_in_place$LT$core..option..Option$LT$root..Node", RESUME: "_Unwind_Resume",
    0x39094E0: NEXT, 0x3913600: NEXT, 0x390E190: NEXT, 0x390D330: NEXT,
    0x3935F50: TREE, 0x39340C0: TREE, 0x392E0B0: TREE,
    0x3D8FA20: "drop_in_place$LT$rows..types..Annotation",
    0x458EA60: "vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop",
    0x393DD50: "map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop",
    0x3D92660: "rows..types..UserStates$C$46_usize", 0x3D91D30: "rows..types..Oracle$C$47_usize",
    0x3D8D980: "rows..types..MainOrHip3$C$56_usize",
    0x3D83BA0: "rows..types..Map$LT$u32$C$$LP$u64$C$u64$RP$$GT$$C$51_usize",
    0x3D95330: "rows..types..Map$LT$u64$C$f64$GT$$C$53_usize",
}
DROPS = {
    0x3D8E1F0: [FREE, FREE, FREE, 0x39094E0, 0x39094E0, 0x3D8FA20, 0x3935F50, 0x3D8FA20, RESUME, CLEANUP],
    0x36E0A20: [FREE] * 4,
    0x3D09140: [FREE, FREE, FREE, 0x3913600, 0x39094E0, 0x3935F50, RESUME, CLEANUP],
    0x4234100: [FREE, FREE],
    0x3D93110: [FREE, FREE, 0x458EA60, FREE, 0x393DD50, FREE, 0x3D92660, 0x3D91D30,
                FREE, 0x390E190, 0x390D330, 0x39340C0, FREE, 0x39340C0, FREE, 0x39340C0,
                FREE, 0x3D8D980, FREE, FREE, 0x3D92660, 0x3D91D30, 0x3D83BA0, 0x392E0B0,
                0x3D95330, 0x3D95330, 0x3D95330, 0x3D8D980, RESUME, CLEANUP],
}


def build(*, tests=False):
    from check_array import uw
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp).resolve()
        for name, lib, edition, options in LIBS:
            args = [*RUSTC, "-O", "--edition=" + str(edition), "--crate-type=rlib", "--crate-name", name]
            if name in {"equivalent", "hashbrown", "indexmap", "bytes"}:
                args += ["--cap-lints=allow", "-Ccodegen-units=1"]
            subprocess.run([*args, *options, lib], cwd=path, check=True)
        for source in HERE.glob("*.rs"):
            (path / source.name).write_bytes(source.read_bytes())
        cmd = [*RUSTC, "--edition=2024", "--extern", "root=libroot.rlib",
               "--extern", "bytes=libbytes.rlib", "--extern", "indexmap=libindexmap.rlib", "rows.rs"]
        if tests:
            for n in (0, 3):
                subprocess.run([*cmd, "--test", f"-Copt-level={n}", "-o", "test-rows"], cwd=path, check=True)
                result = subprocess.check_output(["./test-rows", "--test-threads=1"], cwd=path)
                require(b"7 passed; 0 failed" in result, "Rust tests")
                print("Rust", "-O" + str(n), "seven passed")
        objects = {}
        for mode, options in [("visitors", []), ("owned", ["--cfg", "owned"])]:
            out = path / mode
            out.mkdir()
            subprocess.run([*cmd, *PROFILE, "--out-dir", out, *options],
                           cwd=path, check=True)
            functions = {}
            for obj in sorted(out.glob("rows.rows.*.rcgu.o")):
                elf = uw.Object(obj.read_bytes())
                for names, sec, off, size in elf.functions():
                    for name in names:
                        require(name not in functions, "duplicate " + name)
                        functions[name] = elf, sec, off, size
            objects[mode] = functions
        return objects


def function(objects, name):
    obj, sec, off, size = objects[name]
    require(off == 0 and len(obj.section(sec)) == size, "incomplete STT_FUNC " + name)
    return obj, sec, obj.body(sec, 0, size)[0]


def consumer(t, va):
    from check_array import refs
    start, pc, checks = CONSUMERS[va]
    code = t.body(start)
    edges = {i.address: dest for i, dest in refs(t, start, code).values()}
    require(edges[pc] == va, "consumer " + hex(va))
    instructions = {i.address: i.mnemonic + " " + i.op_str for i in t.disassemble(start, code)}
    require(all(instructions[k] == text for k, text in checks.items()), "parent " + hex(start))
    if start == 0x3D6B5C0:
        vector = t.relative[FIELDS[3] + 24]
        destructor = t.relative[va]
        steps = {i.address: i.mnemonic + " " + i.op_str for fn in [vector, destructor]
                 for i in t.disassemble(fn, t.body(fn))}
        require(vector == 0x3D698A0 and steps[0x3D6990F] == "lea rbp, [r15*8]"
                and steps[0x3D8E213] == "mov rsi, qword ptr [rbx + 0x50]"
                and steps[0x3D8E220] == "shl rsi, 3", "spot stride")
    if start == 0x3714E60:
        switch = edges[0x3714E76]
        require(switch == 0x79C1BC and switch + struct.unpack("<i", t.read(switch + 75 * 4, 4))[0] == 0x3715108,
                "action arm")
    return dict(start=hex(start), site=hex(pc), sha256=sha(code), anchors={hex(k): v for k, v in checks.items()})


def field_id(t, objects, elf, section):
    require(elf.section_name(section).startswith(".data.rel.ro."), "child vtable section")
    ids = []
    for offset, method, dest, reg in [(24, "5visit", "apply", "edi"), (32, "8children", "init", "esi")]:
        kind, sym, add = elf.relocations(section)[offset]
        name = elf.symbol(sym)
        require((kind, add) == (1, 0) and "rows..Field" in name and "root..Visit$GT$" + method in name, name)
        owner, sec, code = function(objects, name)
        ((_, (kind, called, add)),) = owner.relocations(sec).items()
        require((kind, owner.symbol(called), add) == (9, dest, -4), "child boundary")
        value, = [i.operands[1].imm for i in t.disassemble(0, code)
                  if i.mnemonic == "mov" and i.op_str.startswith(reg + ", ")]
        ids.append(value)
    require(ids[0] == ids[1] and ids[0] in FIELDS, "constructor/visit mismatch")
    return ids[0]


def child(t, objects, elf, section, expected):
    index = field_id(t, objects, elf, section)
    require(index == expected, "wrong field ID")
    address = FIELDS[index]
    header = elf.section(section)
    require(len(header) == 40 and header == t.read(address, 40), "child layout " + str(index))
    slots = elf.relocations(section)
    native = {k: t.relative[address + k] for k in range(0, 40, 8) if address + k in t.relative}
    require(set(slots) == set(native) and set(slots) in ({0, 24, 32}, {24, 32}), "child drop")
    if 0 in slots:
        kind, sym, add = slots[0]
        require((kind, add) == (1, 0) and "drop_in_place" in elf.symbol(sym), "child drop slot")
    return dict(id=index, address=hex(address), object_hex=header.hex(), methods=[
        dict(offset=k, target=hex(fn), size=len(t.body(fn)), sha256=sha(t.body(fn))) for k, fn in native.items()])


def code_record(t, image, objects, name, va, dests, models, children, mode="visitors"):
    from check_array import refs, uw
    elf, sec, source = function(objects, name)
    code = t.body(va)
    rel = [dict(offset=k, kind=kind, addend=add, width=4)
           for k, (kind, _, add) in sorted(elf.relocations(sec).items())]
    cmp = compare(source, code, rel)
    require(cmp["relocation_qualified"], hex(va) + str(cmp))
    external = refs(t, va, code)
    require(set(external) == set(elf.relocations(sec)), "nonlocal field set")
    placed, bindings = bytearray(source), []
    for row, dest in zip(rel, dests, strict=True):
        off = row["offset"]
        kind, idx, add = elf.relocations(sec)[off]
        ins, target = external[off]
        symbol = elf.symbol(idx)
        require(add == -4 and not any(source[off:off + 4]), "displacement " + symbol)
        record = dict(instruction=hex(ins.address), symbol=symbol)
        if kind == 2:
            _, _, section, position, _ = elf.syms[idx]
            require(position == 0, "child start")
            value = child(t, objects, elf, section, dest)
            require(children.setdefault(dest, value) == value, "reused child")
            record["field_id"] = dest
            dest = FIELDS[dest]
        elif kind == 4:
            require(dest in DIRECT and DIRECT[dest] in symbol, "direct " + symbol)
        else:
            require(kind == 9 and dest in GOT, "GOT field " + symbol)
            fn, role = GOT[dest]
            require(role in symbol and t.section(dest)["name"] == ".got"
                    and t.relative[dest] == fn, "GOT target " + symbol)
            record["through"] = hex(fn)
        require(dest == target, f"resolved {target:#x} expected {dest:#x}")
        record["target"] = hex(dest)
        bindings.append(record)
        struct.pack_into("<i", placed, off, dest + add - va - off)
        bad = bytearray(code)
        bad[off] ^= 1
        require(compare(source, bad, rel)["relocation_qualified"] and refs(t, va, bad)[off][1] != dest,
                "masked destination control")
    require(placed == code, "signed PC-relative placement")
    require(not compare(bytes([source[0] ^ 1]) + source[1:], code, rel)["relocation_qualified"], "opcode control")
    frame, native = elf.frame(sec, 0), image.frame(va)
    gaps = uw.differences(frame, native)
    n = uw.program_end(frame["cfa"])
    require(set(gaps) <= {"personality", "cfa"} and frame["lsda"] == native["lsda"]
            and n == uw.program_end(native["cfa"]) and frame["cfa"][:n] == native["cfa"][:n]
            and not any(frame["cfa"][n:]) and not any(native["cfa"][n:]), hex(va) + str(gaps))
    if "personality" in gaps:
        require(frame["personality"] == "rust_eh_personality" and native["personality"] == "0x5cad7b0",
                "exception personality")
    require("range" in uw.differences(dict(frame, range=len(source) - 1), native), "FDE control")
    result = dict(start=va, end=va + len(code), symbol=name, fde=hex(t.fdes[va]["fde"]),
                  mode=mode, source_offset=len(models), source_body_sha256=sha(source),
                  target_body_sha256=sha(code), relocations=rel, bindings=bindings, comparison=cmp,
                  compiler_frame=frame, target_frame=native, unwind_differences=gaps, placed_sha256=sha(placed))
    models.extend(source)
    return result


def descriptor(t, dynamic, objects, va):
    label, erase, size, drop, visitor, ctor, _ = ROWS[va]
    elf, sec, erasure = function(objects, erase)
    ((off, (kind, sym, add)),) = elf.relocations(sec).items()
    _, _, section, pos, _ = elf.syms[sym]
    require((kind, add, pos) == (2, -4, 0) and not any(erasure[off:off + 4]), "erasure " + label)
    header = elf.section(section)
    require(elf.section_name(section).startswith(".data.rel.ro.")
            and struct.unpack("<5Q", header) == (0, size, 8, 0, 0), "layout " + label)
    expected = {24: visitor, 32: ctor}
    if drop:
        expected[0] = drop
    slots = elf.relocations(section)
    require(set(slots) == set(expected), "slot set")
    members = []
    for k, (kind, sym, add) in sorted(slots.items()):
        name, dest = elf.symbol(sym), expected[k]
        require((kind, add) == (1, 0) and t.relative[va + k] == dest, "vtable method")
        if k == 0:
            require("drop_in_place$LT$rows.." + label + "$GT$" in name, name)
        elif k == 24:
            require(name == f"visit_{visitor:x}", name)
        else:
            require(objects[name] == objects["new_" + erase], "constructor or alias " + name)
        _, _, body = function(objects, name)
        members.append(dict(offset=k, kind=kind, addend=add, symbol=name, target=hex(dest),
                            source_size=len(body), source_body_sha256=sha(body),
                            target_size=len(t.body(dest)), target_body_sha256=sha(t.body(dest))))
    rel = [dict(offset=k, kind=8, width=8, addend=dest) for k, dest in sorted(expected.items())]
    native = t.read(va, 40)
    comparison = compare_data(header, native, rel, dynamic, va)
    require(comparison["raw_equal"] and t.section(va)["name"] == ".data.rel.ro", "raw table " + label)
    record = dict(address=va, label=label + " dyn Visit", section=".data.rel.ro", size=len(header),
                  slots=members, relocations=rel, comparison=comparison,
                  source_body_sha256=sha(header), target_body_sha256=sha(native), consumer=consumer(t, va),
                  coercion=dict(name=erase, code_hex=erasure.hex(), relocation_offset=off))
    return header, record


def dynamic_slots(t):
    rel, = [s for s in t.sections if s["name"] == ".rela.dyn"]
    slots = {}
    for address, info, addend in struct.iter_unpack("<QQq", t.read(rel["address"], rel["size"])):
        if any(va <= address < va + 40 for va in ROWS):
            require(address not in slots and info == 8, "unexpected dynamic relocation")
            slots[address] = (info, addend)
    return slots


def extra_models(t, builds, seen):
    """Retain unsuccessful bodies too. These never contribute registered windows."""
    result = []
    for (mode, va), sym in sorted(seen.items()):
        if sym not in builds[mode]:
            continue
        elf, sec, source = function(builds[mode], sym)
        code = t.body(va)
        rows = [dict(offset=k, width=4, kind=kind, addend=add)
                for k, (kind, _, add) in sorted(elf.relocations(sec).items())]
        check = compare(source, code, rows) if len(source) == len(code) else None
        result.append(dict(start=hex(va), symbol=sym, mode=mode, source_size=len(source),
                           target_size=len(code), source_hex=source.hex(), source_body_sha256=sha(source),
                           target_body_sha256=sha(code), relocations=rows, comparison=check))
    return result


def measure(t, image, dynamic, builds):
    primary, owned = builds["visitors"], builds["owned"]
    models, tables = bytearray(), bytearray()
    records, descriptors, children = [], [], {}
    for va, (label, erase, _, drop, visit, ctor, ids) in ROWS.items():
        header, row = descriptor(t, dynamic, primary, va)
        row["source_offset"] = len(tables)
        tables.extend(header)
        descriptors.append(row)
        methods = {m["offset"]: m["symbol"] for m in row["slots"]}
        records.append(code_record(t, image, primary, methods[24], visit, [*ids, DROP, RESUME], models, children))
        records.append(code_record(t, image, primary, methods[32], ctor, [MALLOC, FAIL], models, children))
        if drop:
            mode, sym = "visitors", methods[0]
            if label == "Clearinghouse":
                # In the erasure build this symbol instead calls a separate PerpMeta drop.
                require(len(function(primary, sym)[2]) == 679, "separate metadata drop control")
                mode = "owned"
                obj, sec, _ = function(owned, "owned_row")
                ((_, (_, idx, _)),) = obj.relocations(sec).items()
                sym = obj.symbol(idx)
                require("drop_in_place$LT$rows..Clearinghouse$GT$" in sym, "ownership probe")
            records.append(code_record(t, image, builds[mode], sym, drop, DROPS[drop], models, children, mode))
    require(len(records) == 17, "method count")
    require({r["start"] for r in records} == {address for _, address in dynamic.values()},
            "one comparison per method")
    seen = {}
    for r in records:
        for ref in r["bindings"]:
            dest = int(ref["target"], 16)
            if dest in DIRECT or dest in GOT:
                key = r["mode"], dest
                require(seen.setdefault(key, ref["symbol"]) == ref["symbol"], "shared destination")
    require(len({seen["visitors", i] for i in [0x39094E0, 0x3913600]}) == 2, "set/follower iterators")
    require(len({seen["owned", i] for i in [0x390E190, 0x390D330]}) == 2, "volume/set iterators")
    require(set(children) == set(FIELDS) and len(tables) == 240 and len(dynamic) == 17, "field/table census")
    # Equal header, equal drop presence and different type and methods.
    require(tables[80:120] == tables[120:160], "same-layout control")
    try:
        descriptor(t, {**dynamic, 0x6477C00 + 24: (8, 0x4426B20)}, primary, 0x6477C00)
    except ValueError:
        pass
    else:
        raise ValueError("accepted Action75 as Vault")
    obj, sec, _ = function(primary, "visit_3d1d470")
    children_by_index = [obj.syms[i][2] for _, (kind, i, _) in sorted(obj.relocations(sec).items()) if kind == 2]
    require(children[5]["object_hex"] == children[6]["object_hex"], "equal child headers")
    try:
        child(t, primary, obj, children_by_index[4], 6)
    except ValueError:
        pass
    else:
        raise ValueError("accepted deploy gas amount as token")
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for _, p, _, _ in LIBS}
    for file in sorted(HERE.glob("*.rs")):
        inputs[str(PACKET / file.name)] = sha(file.read_bytes())
    seen["visitors", 0x3D93110] = descriptors[-1]["slots"][0]["symbol"]
    additional = extra_models(t, builds, seen)
    proof = dict(extra_models=additional, target_sha256=SHA, rustc=RUSTC, profile=PROFILE, inputs=inputs,
                 tables=descriptors, records=records, fields=list(children.values()))
    return proof, bytes(models), bytes(tables)


def registered(read):
    """Read only the existing layout evidence, with its registered source hashes."""
    registry = loads_evidence(read("research/data-windows.json"))
    require(registry["targets"]["node115"] == {"sha256": SHA, "path": "artifacts/node/115/hl-node"},
            "registered target")
    require(registry["shards"].count(SHARD) == 1 and
            "research/data-windows/abci-inlined-root-rows.json" not in registry["shards"],
            "expected existing descriptor shard only")
    for name in ("candidates.json", "model.bin"):
        path = LAYOUT + name
        require(registry["evidence_sha256"].get(path) == PINS[path], "registered digest " + name)
    files = {}
    for path, digest in PINS.items():
        files[path] = read(path)
        require(sha(files[path]) == digest, "pinned input " + path)
    shard = loads_evidence(files[SHARD])
    candidates = loads_evidence(files[LAYOUT + "candidates.json"])
    model = loads_evidence(files[LAYOUT + "model.json"])
    require(candidates["target_sha256"] == SHA and shard["schema_version"] == 1 and
            not shard["windows"], "layout evidence target and schema")
    require(model["crate_sha256"] == PINS[LAYOUT + "crate/src/lib.rs"] and
            model["model_sha256"] == PINS[LAYOUT + "model.bin"], "layout model provenance")
    return (shard["data_windows"], candidates["records"], model["layouts"], files[LAYOUT + "model.bin"])


def cross_check(proof, tables, read, dynamic, registration):
    """Join by address. Action75 and Vault intentionally share one stand-in."""
    windows, candidates, layouts, blob = registration
    require(proof["target_sha256"] == SHA and len(tables) == 40 * len(ROWS) and
            [row["address"] for row in proof["tables"]] == list(ROWS), "typed table inventory")
    joined = []
    for i, row in enumerate(proof["tables"]):
        va = row["address"]
        name, _, size, drop, visit, create, _ = ROWS[va]
        layout = ("d" if drop else "n") + f"_{size}_8"
        matches = [(j, w) for j, w in enumerate(windows)
                   if w["address"] < va + 40 and va < w["address"] + w["size"]]
        require(len(matches) == 1, "descriptor overlap " + name)
        j, w = matches[0]
        require(w["id"] == f"node115-abci-visit-descriptor-{va:x}" and w["address"] == va and
                w["target"] == "node115" and w["component"] == "abci" and
                w["section"] == row["section"] == ".data.rel.ro" and w["size"] == row["size"] == 40,
                "registered window " + name)
        path = LAYOUT + "candidates.json"
        pointer = w["relocations"]["pointer"]
        require(w["evidence"] == w["relocations"]["path"] == path and len(pointer) == 3 and
                pointer[0] == "records" and pointer[2] == "relocations" and
                type(pointer[1]) is int and 0 <= pointer[1] < len(candidates), "candidate pointer " + name)
        candidate = candidates[pointer[1]]
        require(candidate["address"] == hex(va) and candidate["size"] == 40 and
                candidate["state"] == "kept" and candidate["owners"] == [["abci", None]] and
                not candidate["covered_by"] and not candidate["inner_references"] and
                not candidate["data_references"], "candidate identity " + name)
        require(candidate["layout"] == layout and candidate["item_size"] == size and
                candidate["item_align"] == 8, "candidate layout " + name)
        site = row["consumer"]["site"]
        require(site == hex(CONSUMERS[va][1]) and
                [(c["site"], c["component"], c["dependency"]) for c in candidate["code_references"]]
                == [(site, "abci", None)], "candidate consumer " + name)
        require(candidate["visit"][0] == hex(visit) and candidate["children"][0] == hex(create),
                "candidate methods " + name)

        stand_in = layouts[layout]
        origin = stand_in["source_offset"]
        native = read(va, 40)
        digest = sha(native)
        require(w["source"] == dict(path=LAYOUT + "model.bin", encoding="binary", offset=origin,
                                    length=40, body_sha256=digest) and
                stand_in["section"].startswith(".data.rel.ro.") and 0 <= origin <= len(blob) - 40 and
                origin % 40 == 0, "registered source " + name)
        typed = tables[i * 40:i * 40 + 40]
        require(row["source_offset"] == 40 * i and row["label"] == name + " dyn Visit" and
                typed == blob[origin:origin + 40] == native == struct.pack("<5Q", 0, size, 8, 0, 0),
                "typed, layout and native bodies " + name)
        require(digest == w["target_body_sha256"] == candidate["target_body_sha256"] ==
                stand_in["source_body_sha256"] == row["source_body_sha256"] == row["target_body_sha256"],
                "descriptor digest " + name)
        methods = [(k, dest) for k, dest in [(0, drop), (24, visit), (32, create)] if dest]
        for slots in (stand_in["model_relocations"], row["slots"]):
            require([(r["offset"], r["kind"], r["addend"]) for r in slots] ==
                    [(k, 1, 0) for k, _ in methods], "object relocation slots " + name)
        require([int(r["target"], 16) for r in row["slots"]] == [dest for _, dest in methods],
                "typed destinations " + name)
        rel = candidate["relocations"]
        require(rel == row["relocations"] == [dict(offset=k, width=8, kind=8, addend=dest)
                                             for k, dest in methods], "RELATIVE records " + name)
        require(compare_data(typed, native, rel, dynamic, va) == row["comparison"],
                "native relocation comparison " + name)
        joined.append((hex(va), name, j, pointer[1], layout, origin, len(rel)))
    return joined


def encode(value):
    return json.dumps(value, indent=2, default=bytes.hex, sort_keys=True).encode() + b"\n"


def run(write):
    sys.path.insert(0, str(BASE / "RE-009-node115-abci-root-array2048"))
    import check_array as a
    t = a.Target()
    require(sha(t.data) == SHA == a.SHA and a.imports(t)[RESUME] == "_Unwind_Resume", "target and PLT")
    print("node #115", a.SHA)
    print(subprocess.check_output(RUSTC[:2] + ["-V"], text=True).strip(), *RUSTC[2:], *PROFILE)
    registration = registered(lambda path: (ROOT / path).read_bytes())
    image, dynamic = a.uw.Image(t.data), dynamic_slots(t)
    first = measure(t, image, dynamic, build(tests=True))
    require(first == measure(t, image, dynamic, build()), "two-build drift")
    proof, bodies, tables = first
    for r in proof["records"]:
        c = r["comparison"]
        print(hex(r["start"]), r["mode"], "bytes", c["bytes"], "raw", c["raw_equal_bytes"],
              "outside", c["non_relocation_bytes"], "placed", c["bytes"], "fields", len(r["relocations"]),
              "unwind", r["unwind_differences"])
    for r in proof["tables"]:
        print(hex(r["address"]), r["label"], "40 raw equal, slots", len(r["slots"]),
              "visitor object / target sizes", [[m["source_size"], m["target_size"]] for m in r["slots"]])
    for mode in ["visitors", "owned"]:
        rows = [r for r in proof["records"] if r["mode"] == mode]
        print(mode, "matched", len(rows), "bytes", sum(r["comparison"]["bytes"] for r in rows),
              "raw", sum(r["comparison"]["raw_equal_bytes"] for r in rows),
              "outside", sum(r["comparison"]["non_relocation_bytes"] for r in rows),
              "relocations", sum(len(r["relocations"]) for r in rows))
    for model in proof["extra_models"]:
        label = "different length"
        if model["comparison"] is not None:
            label = "qualified" if model["comparison"]["relocation_qualified"] else "different bytes"
        print(model["start"], model["mode"], "extra", model["source_size"], model["target_size"], label)
    print("Two matching builds. Six tables, 17 relative words, 56 child identities. Negative controls passed.")
    print("Existing descriptor shard", SHARD, PINS[SHARD])
    print("address type window_index candidate_index layout model_offset RELATIVE_count")
    for row in cross_check(proof, tables, t.read, dynamic, registration):
        print(*row)
    print("Six registered descriptors independently checked. No new registrations.")
    expected = {
        HERE / "bodies.bin": bodies, HERE / "tables.bin": tables, HERE / "records.json": encode(proof),
    }
    for path, data in expected.items():
        if write:
            require(not path.is_symlink(), "refusing to replace symlink")
            path.write_bytes(data)
        actual = path.read_bytes()
        if path.name == "records.json":
            require(a.stable_symbols(actual) == a.stable_symbols(data), path.name)
        else:
            require(actual == data, path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate local compiler records and binaries only")
    run(parser.parse_args().write)
