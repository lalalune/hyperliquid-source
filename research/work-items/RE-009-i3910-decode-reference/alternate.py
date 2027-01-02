"""Control build with the same reader and drop functions owned by the binary crate."""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct

from check import HERE, N, SAME, digest, masked_hash, refs, require, root, score, verify


def stage(directory):
    directory.mkdir(parents=True, exist_ok=False)
    for file in ["Cargo.lock", "admission.rs", "tags.rs"]:
        shutil.copyfile(HERE / file, directory / file)
    manifest = (HERE / "Cargo.toml").read_text()
    manifest = manifest.replace('path = "probe.rs"', 'path = "admission.rs"')
    manifest = manifest.replace('path = "driver.rs"', 'path = "probe.rs"')
    manifest = manifest.replace("codegen-units = 2", "codegen-units = 16")
    manifest = manifest.replace("../../../src", str(Path("src").resolve()))
    (directory / "Cargo.toml").write_text(manifest)
    src = (HERE / "probe.rs").read_text()
    allocator = (HERE / "driver.rs").read_text().split("fn main()")[0]
    src = src.replace("pub mod admission;\n", "\n"+allocator)
    src = src.replace("pub fn exercise_all()", "fn main()")
    (directory / "probe.rs").write_text(src)


def extract(release, target, primary):
    from elftools.elf.elffile import ELFFile

    elf_bytes = (release / "decode-reference").read_bytes()
    elf = ELFFile(io.BytesIO(elf_bytes))
    text_sec = elf.get_section_by_name(".text")
    text = text_sec.data()
    functions = {sym["st_value"]: sym for sym in elf.get_section_by_name(".symtab").iter_symbols()
                 if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] > 0}
    start, = [p for p, s in functions.items() if s["st_size"] == N-2 and "EvmArchiveBlock" in s.name]
    rels = sorted((r["r_offset"]-start, r["r_info_type"]) for r in
                  elf.get_section_by_name(".rela.text").iter_relocations() if start <= r["r_offset"] < start+N-2)
    unchanged = [f for f in primary["fields"] if f["class"] not in SAME]
    required = {int(f["to"], 16) for f in unchanged}
    rows = refs.windows(release / "deps", target, sorted(required), refs.placer.library())
    # Track the particular linked child. Do not select an unrelated, same-size drop.
    hits, switches, details = {}, [], []
    shift = 0
    for f, (off, kind) in zip(primary["fields"], rels, strict=True):
        if f["kind"] != kind:
            require((f["kind"], kind) == (9, 4) and f["offset"] in (0xc7, 0x7d6), "unexpected call form")
            shift += 1
        require(f["offset"] == off+shift, "changed field order")
        if f["class"] in SAME and f["offset"] not in (0xc7, 0x7d6):
            continue
        require(kind == 4, "direct call expected")
        p = start+off
        code_at = p-text_sec["sh_addr"]
        require(text[code_at-1] == 0xe8, "direct call opcode")
        dest = p+4+struct.unpack_from("<i", text, code_at)[0]
        sym = functions[dest]
        info = {"primary_offset": hex(f["offset"]), "alternate_offset": hex(off), "to": f["to"],
                "symbol": refs.plain(sym.name), "linked_va": hex(dest), "size": sym["st_size"]}
        if f["offset"] in (0xc7, 0x7d6):
            require("any_num" in sym.name, "different numeric helper")
            switches.append(info)
            continue
        candidates = [q for q in rows if (q["start"], q["symbol"]) == (f["to"], info["symbol"])]
        loc = dest-text_sec["sh_addr"]
        code = text[loc:loc+sym["st_size"]]
        info["linked_sha256"] = digest(code)
        if candidates:
            chosen = candidates[0].copy()
            chosen.pop("body")
            chosen["harness"] = HERE.name + "/alternate"
            require(chosen["bytes"] == len(code) and masked_hash(code, chosen["fields"]) == chosen["sha256"],
                    "linked child differs from compiler output")
            hits[f["to"]] = chosen
        details.append(info)
    require(len(switches) == 2 and len(details) == len(unchanged), "missing linked uses")
    return {"elf_sha256": digest(elf_bytes), "reader_start": hex(start), "reader_bytes": N-2,
            "reader_sha256": digest(text[start-text_sec["sh_addr"]:][:N-2]), "fields": len(rels),
            "changes": switches, "remaining": details, "helpers": [hits[a] for a in sorted(hits)]}


def validate(target, primary, data):
    require((data["reader_bytes"], data["fields"]) == (12253, 172), "different control reader")
    require([r["primary_offset"] for r in data["changes"]] == ["0xc7", "0x7d6"], "any_num call forms")
    expected = [(hex(f["offset"]), f["to"]) for f in primary["fields"] if f["class"] not in SAME]
    require([(r["primary_offset"], r["to"]) for r in data["remaining"]] == expected, "coverage mismatch")
    counts = {}
    for row in data["helpers"]:
        verify.check(target, row)
        linked = [info for info in data["remaining"] if info["to"] == row["start"]]
        require(len(linked) == 2 and all(info["symbol"] == row["symbol"] and info["size"] == row["bytes"]
                                       for info in linked), "missing linked helper")
        counts[row["start"]] = [score(row), len(row["fields"])]
    print(f'CONTROL ELF {data["elf_sha256"]}  reader 12253 B (excluded)')
    print("Each helper checked on its own", counts)
    require(counts == {"0x18a49a0": [24, 24], "0x18a4f00": [6, 6], "0x2327c00": [4, 4], "0x2327e80": [6, 7]},
            "different control helper result")
    print("PASS four linked helper bodies. No combined score.")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--built", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.stage:
        stage(args.stage)
        return
    require(not args.write or args.built is not None, "need fresh compiler output")
    main_reader = root(json.loads((HERE / "records.json").read_text()))
    target = refs.Target()
    verify.check(target, main_reader)
    path = HERE / "alternate.json"
    data = extract(args.built, target, main_reader) if args.built else json.loads(path.read_text())
    validate(target, main_reader, data)
    if args.write:
        path.write_text(json.dumps(data, indent=2)+"\n")


if __name__ == "__main__":
    main()
