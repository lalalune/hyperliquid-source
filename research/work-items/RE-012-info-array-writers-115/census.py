"""RE-012 #3921. Bind two array writers to #115 response dispatch and row projections."""
import argparse
import io
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
margin = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs = (margin[k] for k in ("base", "q", "relocs"))
sha, require = q["sha"], q["require"]
GROW = margin["GROW"]
WINDOW_PREFIX = "node115-info-array-writers-"
ORDERS, ACCOUNTS = 0x2EAD460, 0x2EB4BB0
ROOTS = {ORDERS: "Frontend open order JSON sequence, stride 168",
         ACCOUNTS: "Subaccount JSON sequence, stride 344"}
# entry, Rust type, stride, dispatcher site, response wrapper, wrapper site, row, projected fields
PATHS = {
    ORDERS: ("frontend", "FrontendOrder", 168, 0x2F00FB7, 0x2EFC340, 0x2EFC391, 0x2F15790,
             [(0, "coin"), (24, "triggerCondition"), (48, "children"), (72, "orderType")]),
    ACCOUNTS: ("accounts", "SubAccount", 344, 0x2F013E7, 0x2EF6040, 0x2EF6260, 0x2F135D0,
               [(168, "name")]),
}


def objects(folder):
    obj = {}
    for path in sorted(folder.glob("top.ser.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == len(sec.data()), "symbol extent")
            require(sym.name not in obj, "duplicate symbol")
            obj[sym.name] = elf, sec
    return obj


def sequence(obj, entry):
    elf, sec = obj[entry]
    edge, = list(relocs(elf, sec.name))
    off, kind, name, add, _ = edge
    require((off, kind, add) == (1, 4, -4) and "collect_seq17" in name, "entry edge")
    return name


def incoming(node, dispatch, wrapper, site, va):
    found = {}
    for a, pc, dest in [(0x2F00C30, dispatch, wrapper), (wrapper, site, va)]:
        ins, = [i for i in node.instructions(a) if i.address == pc]
        require(ins.mnemonic == "call" and ins.op_str == hex(dest), "wrong response wrapper")
        found[hex(pc)] = dict(fde=node.frame(a), dest=hex(dest), raw=ins.bytes.hex())
    return found


def projection(node, addr, keys):
    ins = list(node.instructions(addr))
    found = {}
    for off, key in keys:
        for j, i in enumerate(ins):
            if i.mnemonic != "lea" or not i.op_str.startswith("rsi, [rip"):
                continue
            ptr = i.address + i.size + i.disp
            if node.read(ptr, len(key), ".rodata") != key.encode():
                continue
            data = ins[j-1:j+5]
            require(("mov", f"edx, {hex(len(key)) if len(key) >= 10 else len(key)}")
                    in [(x.mnemonic, x.op_str) for x in data], "field length")
            op = ("lea", f"rcx, [rbx + {hex(off)}]") if off else ("mov", "rcx, rbx")
            require(op in [(x.mnemonic, x.op_str) for x in data], "field address")
            found[key] = dict(offset=off, pool=hex(ptr), site=hex(i.address),
                              raw=b"".join(x.bytes for x in data).hex())
    require(len(found) == len(keys), "row projection")
    return found


def mismatch(node, obj, sym, target):
    elf, sec = obj[sym]
    require(len(sec.data()) != len(node.code(target)), "expected unequal extent")
    print(hex(target), "unmatched", len(sec.data()), "vs", len(node.code(target)))
    return dict(symbol=sym, raw=sec.data().hex(), fde=node.frame(target), target=node.code(target).hex(),
                references=[r[:4] for r in relocs(elf, sec.name)])


def census(build):
    node = q["Image"](q["NODE"])
    obj, pic = (objects(build / d) for d in ("static", "pic"))
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == 307]
    rows, gaps, reserves = [], {}, set()
    blob = bytearray()
    for va, (entry, typ, stride, dispatch, wrapper, site, writer, keys) in PATHS.items():
        name = sequence(obj, entry)
        elf, sec = obj[name]
        plan = [(typ, 4, writer)] * 2 + [GROW] * 3
        row = base["compare"](node, elf, sec, va, (307, name, plan))
        fields = row["fields"]
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"] and not row["unwind"]["sites"], "CFI")
        require(fields[0]["symbol"] == fields[1]["symbol"], "first and later writers")
        reserves.update(f["symbol"] for f in fields[2:])
        raw = sec.data()
        mask = {f["offset"] + i for f in fields for i in range(4)}
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                         enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == [va], "ambiguous stride")
        print(hex(va), "unique of", len(spans), "same-size single-start FDEs")
        # The zero case skips the first row, later iterations decrement the
        # remaining byte count before testing it at the loop head.
        ins = {i.address-va: i for i in node.instructions(va)}
        require(ins[50].op_str == "r12, r12" and ins[53].mnemonic == "je"
                and ins[53].op_str == hex(va+210), "empty array")
        require(ins[79].mnemonic == "imul" and ins[79].operands[-1].imm == stride, "stride")
        for i in (93, 162):
            require(ins[i].mnemonic == "add" and ins[i].operands[-1].imm == -stride, "remaining")
        for i, branch in [(73, "jne"), (174, "jmp")]:
            require(ins[i].mnemonic == branch and ins[i].op_str == hex(va+232), "row error")
        require(ins[172].mnemonic == "je" and ins[172].op_str == hex(va+112), "later success")
        require(ins[118].mnemonic == "je" and ins[118].op_str == hex(va+206), "loop exit")
        require(ins[115].op_str == "r12, r12", "remaining test")
        row.update(start=va, end=va+307, label=ROOTS[va], source_offset=len(blob), symbol=name,
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)), stride=stride,
                   incoming=incoming(node, dispatch, wrapper, site, va), projection=projection(node, writer, keys))
        rows.append(row)
        blob.extend(raw)
        alt = sequence(pic, entry)
        alt_refs = list(relocs(pic[alt][0], pic[alt][1].name))
        require([r[2] for r in alt_refs] == [f["symbol"] for f in fields], "same PIC callees")
        require([r[1] for r in alt_refs] == [9, 9, 4, 4, 4] and len(pic[alt][1].data()) == 303, "PIC control")
        gaps[entry] = dict(pic=mismatch(node, pic, alt, va),
                           element=mismatch(node, obj, fields[0]["symbol"], writer))
    diffs = [i for i, (x, y) in enumerate(zip(blob[:307], blob[307:])) if x != y]
    print("stride control", diffs)
    require(diffs == [82, 83, 89, 90, 96, 97, 158, 159, 165, 166] and all(i not in mask for i in diffs), "cross-stride control")
    reserve, = reserves
    helper = base["compare"](node, *obj[reserve], GROW[2], margin["PLAN"][GROW[2]])
    grow = helper["fields"][1]["symbol"]
    gaps["static_grow"] = mismatch(node, obj, grow, 0x2EF3680)
    other = base["compare"](node, *pic[reserve], GROW[2], margin["PLAN"][GROW[2]])
    grow = other["fields"][1]["symbol"]
    finish = base["compare"](node, *pic[grow], 0x2EF3680, margin["PLAN"][0x2EF3680])
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "top.rs", HERE / "build.sh"]
    doc = dict(target_sha256=q["SHA"], records=rows, stride_differences=diffs, gaps=gaps,
               reserve=helper, pic_reserve=other, pic_grow=finish, runtime=base["bindings"](node),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "checked response paths, CFI, LSDA and edge controls")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            dependency="vendored-crates", source_kind="serde_core collect_seq with serde_json",
                            boundary_basis="Full #115 FDE, JSON array call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
