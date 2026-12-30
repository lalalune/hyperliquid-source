"""Bind the Zstandard function-pointer tables in .data.rel.ro of node #115 to rebuilt zstd-sys 2.0.13+zstd.1.5.6 objects.

Usage: python3 verify.py                  check the committed records against #115 only (no rebuild)
       python3 verify.py CACHE            rebuild and check compiled.bin, records.json and the shard
       python3 verify.py CACHE --write    rebuild and write them
CACHE is a directory holding the locked .crate archives (for example ~/.cargo/registry/cache/index.crates.io-*).
"""
import argparse
import json
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-zstd-source-link")
sys.path.insert(0, str(PRIOR))
import rebuild as z  # noqa: E402
from rebuild import require, digest  # noqa: E402

SHARD = ROOT / "research/data-windows/dep-native-libraries-zstd-pointer-tables.json"
REL = lambda p: p.relative_to(ROOT).as_posix()


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def byte_windows():
    out = dict()
    for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
        d = json.loads(path.read_text())
        for w in (d.get("windows", []) if isinstance(d, dict) else d):
            if w.get("target") == "node115" and isinstance(w.get("start"), int):
                out[w["start"]] = w
    return out


def public_symbols(objects, placed):
    found = dict()
    for unit, obj in objects.items():
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            info = s["st_info"]
            if info["type"] != "STT_FUNC" or info["bind"] == "STB_LOCAL" or not isinstance(s["st_shndx"], int):
                continue
            key = (unit, obj.get_section(s["st_shndx"]).name)
            if key in placed:
                found.setdefault(s.name, set()).add(placed[key] + s["st_value"])
    require(all(len(v) == 1 for v in found.values()), "one address per public function")
    return dict((k, min(v)) for k, v in found.items())


def analyze(objects):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == z.TARGET, "target digest")
    prior = json.loads((PRIOR / "linked-comparison.json").read_bytes())
    elf = ELFFile(BytesIO(node))
    placed = dict(((r["unit"], r["section"]), r["va"]) for r in prior["text_placements"])
    public = public_symbols(objects, placed)
    _, _, relative = z.imports(elf)
    _, facts = z.pointer_tables(elf, objects, placed, public, relative)
    require(sorted((f["unit"], f["section"], f["va"], f["entries"]) for f in facts)
            == sorted((f["unit"], f["section"], f["va"], f["entries"]) for f in prior["pointer_tables"]),
            "pointer tables equal the source-link report")
    drr = elf.get_section_by_name(".data.rel.ro")
    data, base = drr.data(), drr["sh_addr"]
    dyn = dict()
    for name in (".rela.dyn", ".rela.plt"):
        for rel in elf.get_section_by_name(name).iter_relocations():
            dyn.setdefault(rel["r_offset"], []).append((rel["r_info_type"], rel["r_addend"]))
    wins = byte_windows()
    records, blob, log = [], b"", []
    for f in sorted(facts, key=lambda f: f["va"]):
        obj = objects[f["unit"]]
        sec = obj.get_section_by_name(f["section"])
        src, va, size = sec.data(), f["va"], sec["sh_size"]
        tgt = data[va - base:va - base + size]
        require(src == tgt, "bytes " + f["section"])
        rels = dict((r[0], r) for r in z.relocations(obj, f["section"]))
        require(sorted(o for o in dyn if va <= o < va + size)
                == sorted(va + 8 * i for i, e in enumerate(f["entries"]) if e is not None),
                "dynamic relocations inside the table are exactly the non-null slots")
        slots, relocs = [], []
        for i, dest in enumerate(f["entries"]):
            off = 8 * i
            if dest is None:
                require(off not in rels and src[off:off + 8] == bytes(8), "null slot")
                slots.append(dict(offset=off, value=None))
                continue
            require(dyn[va + off] == [(8, dest)], "RELATIVE addend")
            pos, kind, sym, owner, value, addend = rels[off]
            w = wins.get(dest)
            require(w is not None and w.get("dependency") == "native-libraries", "destination window %#x" % dest)
            relocs.append(dict(offset=off, width=8, kind=8, addend=dest))
            slots.append(dict(offset=off, source_type=kind, source_symbol=sym or None, source_section=owner,
                              source_value=value, source_addend=addend, linked_va=hex(dest), window=w["id"]))
        shifted = [s for s in (-8, 8) if all(relative.get(va + s + 8 * i) == e for i, e in enumerate(f["entries"]))]
        require(not shifted, "shifted table rejected")
        uses = sorted(set(s["window"] for s in slots if "window" in s))
        records.append(dict(unit=f["unit"], section=f["section"], address=va,
                            address_hex=hex(va), size=size, source_offset=None, sha256=digest(src),
                            relocations=relocs, slots=slots))
        log.append("%#x %3d B %-14s %-42s slots %2d non-null %2d null %d, %d distinct destination windows; +-8 shift rejected"
                   % (va, size, f["unit"], f["section"], len(slots), len(relocs), len(slots) - len(relocs), len(uses)))
        require(not blob or va >= RUN0 + len(blob), "ordered")
        if not blob:
            globals()["RUN0"] = va
        fill = va - (RUN0 + len(blob))
        require(fill < sec["sh_addralign"] and data[va - fill - base:va - base] == bytes(fill)
                and not any(va - fill <= o < va for o in dyn), "alignment fill before " + f["section"])
        records[-1]["source_offset"] = va - RUN0
        records[-1]["alignment"] = sec["sh_addralign"]
        records[-1]["fill_before"] = fill
        blob = blob + bytes(fill) + src
    return records, blob, log


RUN0 = 0


def outputs(records, blob):
    compiled = REL(HERE / "compiled.bin")
    start = records[0]["address"]
    relocs = [dict(offset=r["source_offset"] + x["offset"], width=8, kind=8, addend=x["addend"])
              for r in records for x in r["relocations"]]
    report = dict(target_sha256=z.TARGET, crate_sha256=z.CRATE, lock_sha256=z.LOCK, run_start=hex(start),
                  run_size=len(blob), compiled_bin_sha256=digest(blob), relocations=relocs, records=records)
    row = dict(id="node115-zstd-ptrtables-%x" % start, target="node115", component="foundation", dependency="native-libraries",
               label="zstd-sys 2.0.13+zstd.1.5.6 function-pointer data: %d .data.rel.ro input sections in link order (%#x, %d B)"
               % (len(records), start, len(blob)),
               section=".data.rel.ro", address=start, size=len(blob), target_body_sha256=digest(blob),
               source=dict(path=compiled, encoding="binary", offset=0, length=len(blob), body_sha256=digest(blob)),
               source_kind="GCC 13.3 zstd-sys 2.0.13+zstd.1.5.6 object .data.rel.ro input sections (RE-002-node115-zstd-source-link build), zero alignment fill",
               boundary_basis="Contiguous run of complete source input sections (blockCompressor, rowBasedBlockCompressors, getAllMatchesFns, legacy v02-v06 HUF decompress tables, v07 defaultCustomMem) with fill below each section alignment; every non-null slot is an R_X86_64_RELATIVE in .rela.dyn whose addend is the source relocation target at its placement (placements from RE-002-node115-zstd-source-link, solved against #115); null slots and fill carry no relocation",
               evidence=REL(HERE / "records.json"),
               relocations=dict(path=REL(HERE / "records.json"), pointer=["relocations"]))
    shard = dict(schema_version=1, windows=[], data_windows=[row])
    return dict([(HERE / "compiled.bin", blob), (HERE / "records.json", (json.dumps(report, indent=1) + "\n").encode()),
                 (SHARD, (json.dumps(shard, indent=1) + "\n").encode())])


def offline_check():
    """Check the committed records against #115 and the registry without rebuilding: returns counts."""
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == z.TARGET, "target digest")
    elf = ELFFile(BytesIO(node))
    drr = elf.get_section_by_name(".data.rel.ro")
    data, base = drr.data(), drr["sh_addr"]
    dyn = dict()
    for name in (".rela.dyn", ".rela.plt"):
        for rel in elf.get_section_by_name(name).iter_relocations():
            dyn.setdefault(rel["r_offset"], []).append((rel["r_info_type"], rel["r_addend"]))
    blob = (HERE / "compiled.bin").read_bytes()
    report = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    require(report["compiled_bin_sha256"] == digest(blob), "compiled.bin digest")
    wins = byte_windows()
    nonnull = 0
    for r in report["records"]:
        va, size = r["address"], r["size"]
        src = blob[r["source_offset"]:r["source_offset"] + size]
        require(src == data[va - base:va - base + size] and digest(src) == r["sha256"], "bytes " + r["section"])
        require(r["source_offset"] == va - report["records"][0]["address"], "run offset")
        live = sorted(o - va for o in dyn if va <= o < va + size)
        require(live == [x["offset"] for x in r["relocations"]], "relocation offsets " + r["section"])
        for x, slot in zip(r["relocations"], [s for s in r["slots"] if s.get("value", 0) is not None]):
            require(dyn[va + x["offset"]] == [(8, x["addend"])] and slot["linked_va"] == hex(x["addend"]), "addend " + r["section"])
            require(wins[x["addend"]]["id"] == slot["window"], "window " + slot["window"])
            nonnull = nonnull + 1
    start = report["records"][0]["address"]
    require(blob == data[start - base:start - base + len(blob)], "whole run equal")
    require(sorted(o - start for o in dyn if start <= o < start + len(blob)) == [x["offset"] for x in report["relocations"]], "run relocations")
    return dict(tables=len(report["records"]), bytes=len(blob), non_null=nonnull,
                null=sum(len(r["slots"]) for r in report["records"]) - nonnull)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cache", type=Path, nargs="?")
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    if a.cache is None:
        print("offline", offline_check())
        return
    with tempfile.TemporaryDirectory() as out:
        objects = z.build(Path("/usr/bin"), Path(out), a.cache.resolve())
        records, blob, log = analyze(objects)
    for line in log:
        print(line)
    print("tables %d, bytes %d, non-null slots %d, null slots %d"
          % (len(records), len(blob), sum(len(r["relocations"]) for r in records),
             sum(len(r["slots"]) - len(r["relocations"]) for r in records)))
    for path, raw in outputs(records, blob).items():
        if a.write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    print("OK")


if __name__ == "__main__":
    main()
