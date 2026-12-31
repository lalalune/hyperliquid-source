"""RE-012 #3921. Complete #115 L4 builders compiled with the iterator in maps.rlib."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-012-info-l4-builders-115"
edges = runpy.run_path(str(PREV / "edges.py"))
probe, prior, q, relocs = (edges[k] for k in ("probe", "prior", "q", "relocs"))
require, sha = q["require"], q["sha"]
WINDOW_PREFIX = "node115-info-l4-cross-crate-"
LOCS = edges["LOCATIONS"]
PATH = edges["PATH_VA"]
PANIC = 0x64DF4C0


def plan(spot):
    side = ("6levels", 4, 0x22EF790 if spot else 0x22EF4C0)
    copy = ("memcpy", 9, 0x64DF508)
    fail = ("panic_in_cleanup", 9, PANIC)
    drop = ("ptr140drop_in_place", 4, 0x2314E30)
    render = ([("6render", 4, 0x23E02C0)] if spot else
              [("6normal", 4, 0x23DE9F0), ("6active", 4, 0x23DDD90)])
    fields = [side, side, copy, *render, copy, ("8grow_one", 9, 0x64E4F68)]
    for addr in list(LOCS)*2:
        fields.extend([("anon.", 2, addr), ("unwrap_failed", 9, 0x64DF830)])
    return fields + [drop, fail, ("ptr40drop_in_place", 4, 0x2437740), fail,
                     ("ptr140drop_in_place", 4, 0x243ACD0), ("ptr161drop_in_place", 4, 0x242AFF0),
                     ("_Unwind_Resume", 4, 0x63F0A50), fail]


def locations(node, objects, refs):
    entries = []
    for field in refs:
        if field["kind"] != 2:
            continue
        addr = int(field["dest"], 16)
        obj, sec, raw = edges["data_object"](objects, field["symbol"], 24)
        ptr, = relocs(obj, sec.name)
        require(ptr[:2] == (0, 1) and ptr[3] == 0, "Location R_X86_64_64")
        _, _, path = edges["data_object"](objects, ptr[2], 96)
        require(path == node.read(PATH, 96, ".rodata") and path.endswith(b"navigate.rs\0"), "path")
        placed = edges["bind"](raw, PATH)
        require(placed == edges["bind"](node.read(addr, 24, ".data.rel.ro"), PATH)
                and struct.unpack("<QII", raw[8:]) == (95, *LOCS[addr]), "Location")
        entries.append(dict(field=field["offset"], pointer=ptr[:4], raw=raw.hex(),
                            placed=placed.hex(), path=path.hex()))
    require(len(entries) == 4, "Location count")
    return entries


def census(folder):
    node = q["Image"](q["NODE"])
    elf = ELFFile(io.BytesIO(node.data))
    direct = probe["callers"](node, elf)
    expected = {0x64EFA28: 0x5CAD7B0, PANIC: 0x1680CAB, 0x64E4F68: 0x59623F0,
                0x64DF830: 0x1680C10, **dict.fromkeys(LOCS, PATH)}
    dyn = elf.get_section_by_name(".rela.dyn").data()
    slots = sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in expected)
    require(slots == sorted((a, 8, v) for a, v in expected.items()), "dynamic references")
    objects = [ELFFile(io.BytesIO(f.read_bytes())) for f in sorted((folder/"main").glob("*.o"))]
    bodies, records = b"", []
    for va, name, size, _ in probe["ROOTS"]:
        spot = name == "spot"
        raw, ops, refs, obj, calls, roles = probe["compiled"](folder/"main", name, True, True)
        wrong = probe["compiled"](folder/"control", name, True, True)[0]
        alone, _, _, solo_obj, _, _ = probe["compiled"](folder/"alone", name, True, True)
        require(raw == alone, "side projection changed code")
        diff = [i for i, (x, y) in enumerate(zip(raw, wrong, strict=True)) if x != y]
        require(diff == ([] if spot else [0x6ff]) and all(wrong[i] == 1 for i in diff), "tag control")
        if not spot:
            probe["dispatch"](ops, [0x6fd], roles["6normal"], roles["6active"])
        target, dests, sites = probe["targets"](node, va)
        require(calls == [pc-va for pc in dests], "call offsets")
        sec = obj.get_section_by_name(".text."+name)
        record = prior["prior"]["compare"](node, obj, sec, va, size, plan(spot), len(bodies))
        operands = {}
        for i in target:
            if "rip" in i.op_str:
                operands[i.address-va+i.disp_offset] = i.address+i.size+i.disp
            elif i.mnemonic == "call":
                require(i.imm_size == 4, "call type")
                operands[i.address-va+i.imm_offset] = i.operands[0].imm
        require(operands == {r["offset"]: int(r["dest"], 16) for r in record["relocations"]}, "bindings")
        require(record["unwind"]["cfi"] == record["unwind"]["target_cfi"], "exact CFI")
        control = prior["base"]["timing"]["frame"](solo_obj, solo_obj.get_section_by_name(sec.name))
        require(control["cfi"] == record["unwind"]["cfi"] + ("00000000" if spot else "")
                and control["sites"] == sites, "standalone frame")
        record.update(control_sha256=sha(wrong), control_offsets=diff, standalone_frame=control,
                      locations=locations(node, objects, record["relocations"]),
                      layout=probe["layout"](ops),
                      cleanup=edges["routes"](target, sites, list(dests), va, 0x48 if spot else 0x40, False))
        records.append(record)
        bodies += raw
    sources = [PREV / f for f in ("snapshot.rs", "verify.py", "edges.py")]
    sources += [HERE.parent / "RE-006-i3915-perp-rows/row.rs"]
    sources += [Path(m["__file__"]) for m in (prior, prior["prior"], prior["dex"], prior["base"],
                                               prior["base"]["timing"], q)]
    report = dict(target_sha256=q["SHA"], records=records, direct=direct, slots=slots,
                  imports=prior["base"]["bindings"](node),
                  inputs={str(f.resolve().relative_to(ROOT)): sha(f.read_bytes()) for f in sources})
    return (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(), bodies


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, ((va, name, size, _), row) in enumerate(zip(probe["ROOTS"], records, strict=True)):
        require((row["start"], row["end"], row["matches"]) == (va, va+size, [va]), "registration")
        windows.append(dict(id=WINDOW_PREFIX+format(va, "x"), component="info-api", target="node115",
                            label=f"L4 {name} snapshot with both sides and account orders",
                            start=va, end=va+size, evidence=evidence, target_body_sha256=row["target_sha256"],
                            source_kind="Independent Rust L4 projection with separate generic map crate",
                            boundary_basis="Full #115 FDE, two direct callers, rustc 1.95.0 STT_FUNC, CIE and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in zip(("census.json", "bodies.bin"), census(args.build), strict=True):
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "drift in "+name)
        print(name, sha(data))
