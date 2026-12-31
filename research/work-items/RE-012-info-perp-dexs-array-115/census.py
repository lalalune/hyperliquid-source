"""RE-012 #3921. Optional perpDexs records in the #115 JSON response."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
arrays = HERE.parent / "RE-012-info-array-writers-115"
prior = runpy.run_path(str(arrays / "census.py"))
margin, base, q, relocs, GROW = (prior[k] for k in ("margin", "base", "q", "relocs", "GROW"))
sha, require = q["sha"], q["require"]
WINDOW_PREFIX = "node115-info-perp-dexs-array-"
VA, WRITER = 0x2EB4E10, 0x2F151B0
ROOTS = {VA: "perpDexs JSON sequence with positional nulls, stride 272"}


def boundaries(node):
    table = 0x642598
    entry = node.read(table + 4 * (37 - 2), 4, ".rodata")
    require(table + int.from_bytes(entry, "little", signed=True) == 0x2F00D56, "tag 37")
    ins = {i.address: i for i in node.instructions(VA)}
    checks = {
        0x2EB4E43: ("test", "r12, r12"), 0x2EB4E46: ("je", "0x2eb4e91"),
        0x2EB4E48: ("xor", "eax, eax"), 0x2EB4E4A: ("cmp", "rax, qword ptr [r14]"),
        0x2EB4E4D: ("jno", "0x2eb4e74"), 0x2EB4E82: ("jne", "0x2eb4eab"),
        0x2EB4E84: ("cmp", "r12, 1"), 0x2EB4E88: ("jne", "0x2eb4eb5"),
        0x2EB4EB5: ("imul", "r12, r12, 0x110"),
        0x2EB4EBC: ("movabs", "r13, 0x8000000000000000"),
        0x2EB4EEE: ("jne", "0x2eb4eab"), 0x2EB4EFE: ("je", "0x2eb4e8a"),
        0x2EB4F1B: ("cmp", "qword ptr [r14], r13"), 0x2EB4F1E: ("jne", "0x2eb4ee0"),
        0x2EB4F54: ("jne", "0x2eb4f00"), 0x2EB4F56: ("jmp", "0x2eb4e8a"),
    }
    for pc, op in checks.items():
        require((ins[pc].mnemonic, ins[pc].op_str) == op, hex(pc))
    for pc, data in [(0x2EB4E38, b"["), (0x2EB4E63, b"null"), (0x2EB4E9E, b"]"),
                     (0x2EB4F10, b","), (0x2EB4F37, b"null")]:
        require(ins[pc].mnemonic == "mov" and ins[pc].bytes.endswith(data), "literal")
    return dict(table_entry=entry.hex(), branches={hex(pc): ins[pc].bytes.hex() for pc in checks})


def census(build):
    node = q["Image"](q["NODE"])
    obj, pic = (prior["objects"](build / d) for d in ("static", "pic"))
    name = prior["sequence"](obj, "dexs")
    elf, sec = obj[name]
    plan = [("PerpDex", 4, WRITER)] * 2 + [GROW] * 5
    row = base["compare"](node, elf, sec, VA, (490, name, plan))
    fields = row["fields"]
    require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"] and not row["unwind"]["sites"], "CFI")
    require(fields[0]["symbol"] == fields[1]["symbol"], "row symbol")
    reserve, = {f["symbol"] for f in fields[2:]}
    blob = sec.data()
    mask = {f["offset"] + i for f in fields for i in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(blob)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), blob, strict=True)))]
    require(matches == [VA], "ambiguous sequence")
    print(hex(VA), "unique of", len(spans), "same-size single-start FDEs")
    row.update(start=VA, end=VA+len(blob), label=ROOTS[VA], source_offset=0, symbol=name,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=list(map(hex, matches)), controls=boundaries(node),
               incoming=prior["incoming"](node, 0x2F00D60, 0x2EF5530, 0x2EF5581, VA),
               projection=prior["projection"](node, WRITER, [(0, "name"), (24, "fullName")]))
    alt = prior["sequence"](pic, "dexs")
    refs = list(relocs(pic[alt][0], pic[alt][1].name))
    require([r[2] for r in refs] == [f["symbol"] for f in fields], "same PIC callees")
    require([r[1] for r in refs] == [9, 9] + [4]*5 and len(pic[alt][1].data()) == 503, "PIC control")
    mismatch = prior["mismatch"]
    gaps = dict(pic=mismatch(node, pic, alt, VA), element=mismatch(node, obj, fields[0]["symbol"], WRITER))
    rows = [row]
    helper = base["compare"](node, *obj[reserve], GROW[2], margin["PLAN"][GROW[2]])
    grow = helper["fields"][1]["symbol"]
    gaps["static_grow"] = mismatch(node, obj, grow, 0x2EF3680)
    other = base["compare"](node, *pic[reserve], GROW[2], margin["PLAN"][GROW[2]])
    grow = other["fields"][1]["symbol"]
    finish = base["compare"](node, *pic[grow], 0x2EF3680, margin["PLAN"][0x2EF3680])
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", arrays / "top.rs", arrays / "census.py", HERE / "build.sh"]
    doc = dict(target_sha256=q["SHA"], records=rows, gaps=gaps,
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
