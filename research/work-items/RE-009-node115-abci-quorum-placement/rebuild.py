"""Recompile the #115 Q/N field visitor pair and replay independent placements."""
from pathlib import Path
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent / "RE-001-node115-first-party-serde-thinlto-census/harness"
LINK = HERE.parent / "RE-009-i3923-abci-relocations"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-evm-filter-identity"))
from paired import Object, ROOT, Target, compare, require, sha

PAIRS = [(0x2885cf0, 0x2885db0), (0x3668d70, 0x3668e30), (0x535a830, 0x535a8f0)]


def compile_units(out):
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == "rustc 1.95.0 (59807616e 2026-04-14)", compiler)
    print(compiler, flush=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "-j6", "--manifest-path", str(HARNESS / "Cargo.toml"), "--target-dir", out],
                   check=True, cwd=ROOT, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
    units = {}
    for path in (out / "release/deps").glob("hl_node115_serde_census-*.hl_node115_serde_census.*rcgu.o"):
        obj = Object(path.read_bytes())
        for sym, (_, _, size) in obj.named.items():
            if "EnumFam67$GT$..deserialize..__FieldVisitor" not in sym:
                continue
            if size not in (187, 64):
                continue
            key = "visit_bytes" if size == 187 else "visit_str"
            require(key in sym and key not in units, sym)
            _, code, fields = obj.function(sym)
            units[key] = (code, [r for r, _ in fields])
    require(len(units) == 2, "missing field visitor")
    return units


def archived():
    units = {}
    for name, folder, index in (("visit_bytes", HARNESS.parent, 33),
                                ("visit_str", HERE.parent / "RE-001-node115-first-party-byte-census", 161)):
        rec = json.loads((folder / "census.json").read_bytes())["records"][index]
        size = rec["end"] - rec["start"]
        code = (folder / "bodies.bin").read_bytes()[rec["source_offset"]:][:size]
        require(sha(code) == rec["source_body_sha256"], name)
        units[name] = code, rec["relocations"]
    return units


def place(start, code, relas, predictions):
    result = bytearray(code)
    for field, p in zip(relas, predictions, strict=True):
        off = field["offset"]
        require(field == dict(offset=p["offset"], kind=p["kind"], addend=p["addend"], width=4)
                and p["addend"] == -4 and result[off:off+4] == bytes(4), "RELA mismatch")
        struct.pack_into("<i", result, off, p["destination_va"] - start - off - 4)
    return bytes(result)


def check_table(t, table):
    require(t.section(table)["name"] == ".data.rel.ro", "table section")
    for slot, letter in ((table, b"Q"), (table+16, b"N")):
        ptr = t.relative[slot]
        require(t.section(ptr)["name"] == ".rodata" and t.read(ptr, 1) == letter
                and struct.unpack("<Q", t.read(slot+8, 8))[0] == 1, "variant ordering")


def replay(t, units):
    archive = json.loads((LINK / "comparison.json").read_bytes())
    require(sha(t.data) == archive["target"]["sha256"], "digest")
    records = {r["start"]: r for r in archive["records"]}
    placed = (LINK / "placed.bin").read_bytes()
    rows = []
    for pair in PAIRS:
        refs = []
        for method, start in zip(("visit_bytes", "visit_str"), pair, strict=True):
            code, fields = units[method]
            row = records[start]
            preds = row["accepted"]
            require(row["full_raw_equal"] and row["unlinked_sha256"] == sha(code), "source")
            linked = place(start, code, fields, preds)
            body = t.body(start)
            cmp = compare(code, body, fields)
            off = row["placed_offset"]
            require(cmp["relocation_qualified"] and linked == body == placed[off:off+len(code)], hex(start))
            refs.append([p["destination_va"] for p in preds if p["rule"] in ("dr_slice_reg3", "nv_serde_err")])
            stores = {}
            for ins in t.disassemble(start, body):
                if ins.mnemonic == "mov" and ins.op_str.startswith("word ptr ["):
                    stores[hex(ins.address)] = ins.operands[1].imm
            require(list(stores.values()) == [9, 0x109], "success stores")
            rows.append(dict(start=start, method=method, fde=t.fdes[start]["fde"], stores=stores,
                             before=cmp["raw_equal_bytes"], differences=cmp["raw_difference_offsets"],
                             linked_sha256=sha(linked), offset=off, fields=preds))
        require(refs[0] == refs[1] and len(refs[0]) == 2, "inconsistent error paths")
        check_table(t, refs[0][0])
    return dict(target_sha256=sha(t.data), harness_lock=sha((HARNESS / "Cargo.lock").read_bytes()),
                harness_source=sha((HARNESS / "src/main.rs").read_bytes()), rows=rows,
                before=sum(row["before"] for row in rows), after=3*sum(len(b) for b, _ in units.values()))


if __name__ == "__main__":
    units = archived()
    if "--rebuild" in sys.argv:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            require(compile_units(Path(tmp)) == units, "compiler bytes or RELAs changed")
    subprocess.run([sys.executable, "-B", LINK / "rebuild.py", "--check"], cwd=ROOT, check=True)
    report = replay(Target(), units)
    path = HERE / "records.json"
    if sys.argv[1:] == ["--rebuild", "--write"]:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    require(report == json.loads(path.read_bytes()), "records drift")
    print(HERE.name, report["target_sha256"], report["before"], "->", report["after"], "raw equal")
