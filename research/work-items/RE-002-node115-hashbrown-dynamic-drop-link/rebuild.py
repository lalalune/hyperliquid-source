"""Resolve the deallocation and unwind branches of ten raw-table drops."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave4-link/rebuild.py"))
V, Z, S, T, F, digest, fields, read, require = (
    G[k] for k in ("V", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
REGISTRY = "364902a19f24ca9962f275da16c41d6b80a427835ac863e54f88a8524a2ebc4c"
W19 = PACKET.parent / "RE-002-node115-unmined-crates-wave19-census"
CENSUS = "7bb3741f20893fb2f4dc5dd2025b7500ea9dc074b6aa0e2c0914d4be164a1cdc"
ARCHIVE = "4481df4e46aad25db3581ffbd764ad7a72893b40c946ec129e37e71e85e0fb9e"
LIB = "f0a8c432f8fed58b9a0777c2427158d052bdc6538257a2f33c3dfc57ae6ed390"
MAIN = "5224afd83ff62d1c2599fd963b8a58622be7f3c7ff82abffc49e1872802cf311"
BODY = "41a28a5518366073bbdff2f03a4cc3aacf8ed8621a58374ce130e84471c333a8"


def compile_result(paths):
    symbols, _ = T["objects"](sorted(paths))
    (obj, sym), = [(obj, t) for name, (obj, t) in symbols.items()
                   if "drop_in_place" in name and "HashMap" in name and "TypeId" in name
                   and "boxed..Box" in name and "core..any..Any" in name and t["st_info"]["type"] == "STT_FUNC"]
    raw = obj.get_section(sym["st_shndx"]).data()
    refs = fields(obj, sym)
    require(not sym["st_value"] and sym["st_size"] == len(raw) and
            all(raw[j:j+4] == bytes(4) and a == -4 for j, k, a, s in refs), "compiler extent and layout")
    return obj, sym, raw, refs


def compare(args):
    p = S["Placement"](args.deps)
    V["versions"](p, args)
    src, rows, reg = (W19 / "bodies.bin").read_bytes(), (W19 / "census.json").read_bytes(), args.registry.read_bytes()
    require(digest(src) == ARCHIVE and digest(rows) == CENSUS and digest(reg) == REGISTRY and
            digest((PACKET / "table_lib.rs").read_bytes()) == LIB and digest((PACKET / "main.rs").read_bytes()) == MAIN,
            "pinned sources")
    registry = {r["start"]: r for r in json.loads(reg)["windows"] if r["target"] == "node115"}
    p.rows, p.got_options = {}, {}
    obj, sym, raw, refs = compile_result(sorted(args.probe.glob("dyn_table.table_lib.*.rcgu.o")))
    require(digest(raw) == BODY and len(raw) == 365 and
            [(j, k, s.name) for j, k, _, s in refs] == [(220, 9, "_rjem_sdallocx"), (293, 9, "_rjem_sdallocx"),
                                                       (353, 9, "_rjem_sdallocx"), (361, 4, "_Unwind_Resume")],
            "deallocator and unwind symbols")
    _, _, wrong, mono_refs = compile_result(sorted((args.probe / "mono").glob("dyn_table.dyn_table.*.rcgu.o")))
    require(len(wrong) == 334 and [j for j, _, _, _ in mono_refs] == [220, 293, 322, 330] and
            mono_refs[2][1] == 4 and not mono_refs[2][3].name, "single-crate cleanup control")
    originals = set()
    for w in json.loads(rows)["windows"]:
        if w["source_body_sha256"] != BODY:
            continue
        v = w["start"]
        r = registry[v]
        start = w["source_body_offset"]
        require(r["source"]["body_sha256"] == BODY and w["end"] == p.frames[v] == r["end"] == v+len(raw) and
                r["id"] == w["id"] and w["target_body_sha256"] == r["target_body_sha256"] and
                w["crate"] == "hashbrown" and "raw..RawTable" in w["source_symbol"] and
                raw == src[start:start+w["source_body_len"]], "original source and full FDE")
        layout = [(f["offset"], f["type"], f["addend"], f["width"]) for f in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, s in refs], "original relocations")
        originals.add(w["source_symbol"])
        p.rows[v] = dict(r, alternate_id=w["id"], original_equal=w["raw_equal_bytes"])
    _, _, hits = p.function(obj, sym)
    require(len(p.rows) == 10 and set(hits) == set(p.rows), "all equivalent compiler layouts")
    # S.Placement resolves the allocator through a disjoint named helper
    # in the native census. The ELF JUMP_SLOT gives the unwind PLT entry.
    targets = {s.name: p.imports[s.name] for j, k, a, s in refs}
    require(p.got[targets["_rjem_sdallocx"]] not in p.rows, "external allocator")
    predicted = {v: ([F["field"](ref, "import", targets[ref[3].name], ref[3].name) for ref in refs], [])
                 for v in sorted(p.rows)}
    controls = []
    for v in sorted(p.rows):
        for j, k, a, s in refs:
            alt = "_rjem_malloc" if k == 9 else "_rjem_sdallocx"
            disp = struct.pack("<i", p.imports[alt]+a-v-j)
            require(disp != read(p.text, v+j, 4), "alternate transfer")
            controls.append(dict(va=v, offset=j, alternate=alt, encoded=disp.hex()))
    inputs = dict(lock=V["LOCK"], baseline_sha256=REGISTRY, census=CENSUS, archive=ARCHIVE, library=LIB,
                  main=MAIN, historical=sorted(originals), destinations=targets, controls=controls,
                  monolithic=dict(length=len(wrong), sha256=digest(wrong),
                                  fields=[(j, k, a, s.name) for j, k, a, s in mono_refs]))
    result = Z["X"]["score"](p, {BODY: (obj, sym, raw, refs)}, predicted, [], inputs)
    linked = result["linked-code.bin"]
    require(len(linked) == 3650 and len(controls) == 40, "all ten drops")
    for row in json.loads(result["linked-comparison.json"])["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[row["offset"]:row["offset"]+row["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], "10 raw-table FDEs, 40 transfers, 40 wrong destinations and 3650 bit flips rejected")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("probe",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
