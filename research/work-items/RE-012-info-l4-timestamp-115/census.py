"""RE-012 #3921. L4 MessagePack timestamp on the direct buffer route."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
prev = runpy.run_path(str(ITEMS/"RE-012-info-request-fields-115/census.py"))
base, q, relocs, require, sha = (prev[k] for k in ("base", "q", "relocs", "require", "sha"))
VA, CALLER, UINT, RESERVE = 0x260F980, 0x25DDF30, 0x25E9F10, 0x231E050
GROW = ("21do_reserve_and_handle", 4, RESERVE)
PLAN = [("3rmp6encode4uint10write_uint", 4, UINT), GROW, GROW]
WINDOW_PREFIX = "node115-info-l4-timestamp-"


def extract(path):
    files = sorted(path.glob("l4_app-*.l4_rmp_user-*.rcgu.o.rcgu.o"))
    require(len(files) == 5, "RMP codegen units")
    candidates = []
    for f in files:
        elf = ELFFile(io.BytesIO(f.read_bytes()))
        for s in elf.iter_sections():
            if s.name.startswith(".text.") and "order..Order$u20$as" in s.name and s.data_size == 1190:
                candidates.append((elf, s))
    (elf, caller), = candidates
    off, kind, name, addend, _ = next(r for r in relocs(elf, caller.name) if r[0] == 0x1f1)
    require((kind, addend) == (4, -4) and "rmp_serde..encode..Compound" in name
            and "SerializeStruct$GT$15serialize_field" in name, "timestamp reference")
    sec = elf.get_section_by_name(name)
    for s in (caller, sec):
        sym, = [x for x in elf.get_section_by_name(".symtab").iter_symbols()
                if x.name == s.name[6:] and x["st_info"]["type"] == "STT_FUNC"]
        require(sym["st_value"] == 0 and sym["st_size"] == s.data_size
                and elf.get_section(sym["st_shndx"]).name == s.name, "section extent")
    return elf, caller, sec


def helpers(node, path, fields):
    """Follow the exact symbols referenced by the caller. Credit only the new field."""
    defs = {}
    for f in sorted(path.glob("*.o")):
        obj = ELFFile(io.BytesIO(f.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                defs.setdefault(sym.name, []).append((obj, sym))
    error = ("12handle_error", 9, 0x64df498)
    alloc = [("_rjem_"+name, 9, dst) for name, dst in
             [("rallocx", 0x64df580), ("realloc", 0x64df588), ("mallocx", 0x64df590), ("malloc", 0x64df480)]]
    plans = [(UINT, 901, [GROW]*9), (RESERVE, 142, [error, ("11finish_grow", 4, 0x231dc90), error]),
             (0x231dc90, 233, alloc)]
    edges = list(fields)
    results = []
    for va, size, plan in plans:
        name, = {r["symbol"] for r in edges if int(r["dest"], 16) == va}
        (obj, sym), = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        require(sym["st_size"] == size and sym["st_value"] == 0 and sec.data_size == size, "helper extent")
        r = base["compare"](node, obj, sec, va, (size, name, plan))
        r["exceptions"] = prev["plain_frame"](node, obj, sec, va)
        edges.extend(r["fields"])
        results.append(r)
    slots = {int(r["dest"], 16) for r in edges if r["kind"] == 9}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn").data()
    bindings = sorted((a, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in slots and k == 8)
    require(len(bindings) == len(slots) == len({a for a, v in bindings}), "allocator slots")
    return dict(records=results, slots=bindings)


def census(build):
    node = q["Image"](q["NODE"])
    obj, caller, sec = extract(build/"normal")
    raw = sec.data()
    record = base["compare"](node, obj, sec, VA, (248, sec.name, PLAN))
    record["exceptions"] = prev["plain_frame"](node, obj, sec, VA)
    fields = record.pop("fields")
    require([r["offset"] for r in fields] == [99, 174, 225]
            and fields[1]["symbol"] == fields[2]["symbol"], "RELA positions")
    calls = [(i.address, i.operands[0].imm) for i in node.instructions(VA) if i.mnemonic == "call"]
    require(calls == [(VA+r["offset"]-1, int(r["dest"], 16)) for r in fields], "outgoing calls")
    sites = [i.address for i in node.instructions(CALLER)
             if i.mnemonic == "call" and i.op_str == hex(VA)]
    require(sites == [0x25DE191] and len(node.code(CALLER)) == 1401, "order call")
    at = sites[0] - CALLER
    setup = node.code(CALLER)[at-10:at]
    require(setup == caller.data()[0x1e6:0x1f0] and caller.data()[0x1f0:0x1f5] == b"\xe8"+bytes(4),
            "load at +120 and timestamp arguments")
    require(raw[0x3c:0x44] + raw[0x4c:0x4d] == b"timestamp", "key")
    bad_obj, _, bad_sec = extract(build/"key")
    changes = [(i, x, y) for i, (x, y) in enumerate(zip(raw, bad_sec.data(), strict=True)) if x != y]
    require(changes == [(76, 112, 113)] and
            [r[:4] for r in relocs(obj, sec.name)] == [r[:4] for r in relocs(bad_obj, bad_sec.name)],
            "same-width control")
    mask = {f["offset"]+j for f in fields for j in range(4)}
    spans = sorted(a for a, rows in node.frames.items() if len(rows) == 1 and rows[0]["end"]-a == 248)
    hits = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                     enumerate(zip(raw, node.code(a), strict=True)))]
    require(hits == [VA], "masked twins")
    for i in set(range(len(raw)))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(base["place"](VA, bad, fields) != node.code(VA), "instruction mutation")
    record.update(start=VA, end=VA+len(raw), source_offset=0, source_body_sha256=record.pop("raw_sha256"),
                  relocations=fields, calls=calls, candidates=spans, matches=hits, key_changes=changes,
                  negative=bad_sec.data().hex(), caller=dict(frame=node.frame(CALLER), sites=sites,
                  setup=setup.hex(), source_size=caller.data_size, source_hash=sha(caller.data()),
                  target_hash=sha(node.code(CALLER)), section=caller.name, source_call=0x1f0),
                  helpers=helpers(node, build/"normal", fields))
    h = ITEMS/"RE-006-i3921-l4-snapshot-serialize/harness"
    inputs = [HERE/"build.sh", ITEMS/"RE-002-node115-rmp-collection-fields/typed.rs"]
    inputs += sorted(p for p in h.rglob("*") if p.suffix in {".rs", ".toml", ".lock"})
    inputs += [Path(m["__file__"]).resolve() for m in (prev, prev["old"], base, base["timing"], q)]
    report = dict(target_sha256=q["SHA"], records=[record],
                  sources={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in inputs},
                  projections={m: sha((build/m/"lib.rs").read_bytes()) for m in ("normal", "key")})
    print("One match among", len(spans), "FDEs. 236 mutations and three shifted destinations rejected.")
    print("Key control", changes, "caller 1190/1401 unmatched")
    return (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r["matches"] == [VA] and r["source_body_sha256"] == bodies_sha, "registration")
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    row = dict(id=WINDOW_PREFIX+format(VA, "x"), component="info-api", dependency="vendored-crates",
               target="node115", start=VA, end=r["end"], evidence=evidence,
               label="L4 direct-buffer MessagePack timestamp field",
               source_kind="rmp-serde 1.3.0 via the independent L4 order projection",
               boundary_basis="Whole #115 FDE, direct order call, full Rust STT_FUNC, CIE and CFI",
               target_body_sha256=r["target_sha256"],
               source=dict(path=source, encoding="binary", offset=0, body_sha256=bodies_sha),
               relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={source: bodies_sha, evidence: census_sha})


register = prev["register"]
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    delta = build_delta(json.loads(report)["records"], sha(bodies), sha(report))
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "drift "+name)
        print(name, sha(data))
    if args.register:
        register(delta)
