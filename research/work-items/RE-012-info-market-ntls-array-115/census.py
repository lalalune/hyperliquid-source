"""RE-012 #3921. Rebuild both maxMarketOrderNtls tuple paths in the node 115 writer."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
arrays = runpy.run_path(str(HERE.parent / "RE-012-info-array-writers-115/census.py"))
amount = runpy.run_path(str(HERE.parent / "RE-012-info-amount-chain-115/census.py"))
margin, base, q, relocs, sha, require, GROW = (
    arrays[k] for k in ("margin", "base", "q", "relocs", "sha", "require", "GROW"))
WINDOW_PREFIX = "node115-info-market-ntls-array-"
SEQ, WRITE, TEXT = (amount[k] for k in ("LIST", "WRITE", "TEXT"))
ROOTS = {SEQ: "maxMarketOrderNtls JSON pairs of byte key and quoted amount"}
DIGITS = ("anon.", 2, 0x641FEE)
PAIR = [DIGITS, DIGITS, margin["COPY"], ("Amount", 4, WRITE)]
PLAN = {SEQ: (1131, "collect_seq17", PAIR * 2 + [GROW] * 11), **amount["PLAN"]}


def sequence(build, mode):
    obj = arrays["objects"](build / mode)
    elf, sec = obj["ntls"]
    (_, kind, name, add, _), = relocs(elf, sec.name)
    require((kind, add) == (4, -4) and "collect_seq17" in name, "adapter")
    return obj, name


def census(build):
    node = q["Image"](q["NODE"])
    obj, name = sequence(build, "normal")
    names = {SEQ: name, TEXT: "format_amount"}
    rows = {}
    for va, plan in PLAN.items():
        sym = names[va]
        require(plan[1] in sym, "symbol")
        row = base["compare"](node, *obj[sym], va, plan)
        rows[va] = dict(row, symbol=sym)
        for edge in row["fields"]:
            dest = int(edge["dest"], 16)
            if dest == 0x64E5BD8:
                dest = TEXT
            if dest in PLAN:
                require(names.setdefault(dest, edge["symbol"]) == edge["symbol"], "split callee")
    links = amount["evidence"](node, amount["objects"](build / "normal"), rows)
    row = rows.pop(SEQ)
    elf, sec = obj[name]
    raw = sec.data()
    digits = b"".join(f"{i:02}".encode() for i in range(100))
    require(node.read(DIGITS[2], 200, ".rodata") == digits, "target digits")
    refs = list(relocs(elf, sec.name))
    table, = {refs[j][2] for j in (0, 1, 4, 5)}
    found = []
    for path in (build / "normal").glob("top.*.o"):
        other = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in other.get_section_by_name(".symtab").iter_symbols():
            if sym.name == table and isinstance(sym["st_shndx"], int):
                data = other.get_section(sym["st_shndx"]).data()[sym["st_value"]:]
                found.append(data[:200])
    require(found == [digits], "source digits")
    links["digits"] = digits.decode()
    ins = {i.address-SEQ: i for i in node.instructions(SEQ)}
    for off, op, args in [
        (0x43, "je", hex(SEQ+0x155)), (0x146, "cmp", "qword ptr [rsp + 8], 1"),
        (0x14C, "jne", hex(SEQ+0x17E)), (0x18F, "add", "r14, 0x10"),
        (0x61, "movzx", "eax, byte ptr [r14]"), (0x1DE, "movzx", "eax, byte ptr [r14]"),
        (0x68, "cmp", "rax, 0x63"), (0x1E5, "cmp", "rax, 0x63"),
        (0x125, "jne", hex(SEQ+0x16F)), (0x2BF, "jne", hex(SEQ+0x16F)),
    ]:
        require((ins[off].mnemonic, ins[off].op_str) == (op, args), "tuple branch")
    mask = {f["offset"] + i for f in row["fields"] for i in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), raw, strict=True)))]
    require(matches == [SEQ], "writer uniqueness")
    print(hex(SEQ), "unique of", len(spans), "same-size single-start FDEs")
    plain, symbol = sequence(build, "plain")
    controls = {"plain": arrays["mismatch"](node, plain, symbol, SEQ)}
    wrapped, symbol = sequence(build, "wrapped")
    elf, sec = wrapped[symbol]
    refs = list(relocs(elf, sec.name))
    require([(a, k, d) for a, k, _, d, _ in refs] ==
            [(f["offset"], f["kind"], -4) for f in row["fields"]], "control fields")
    alt = sec.data()
    diff = [i for i, (x, y) in enumerate(zip(raw, alt, strict=True)) if x != y]
    require(diff == list(range(0x61, 0x68)) + list(range(0x1DE, 0x1E5)), "load order")
    print(hex(SEQ), "nontransparent wrapper differences", diff)
    controls["wrapped"] = dict(symbol=symbol, raw=alt.hex(), differences=diff, references=[r[:4] for r in refs])
    row.update(start=SEQ, end=SEQ+len(raw), label=ROOTS[SEQ], source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=matches)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "ser.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-array-writers-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], controls=controls, helpers=rows, constants=links,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), raw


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
