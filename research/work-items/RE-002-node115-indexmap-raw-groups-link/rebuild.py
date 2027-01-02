"""Predict interleaved hashbrown and IndexMap references from disjoint code and data."""
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path
import argparse
import json
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave4-link/rebuild.py"))
R, V, Z, S, T, F, digest, fields, require, read = (
    G[k] for k in ("R", "V", "Z", "S", "T", "F", "digest", "fields", "require", "read")
)
REGISTRY = "364902a19f24ca9962f275da16c41d6b80a427835ac863e54f88a8524a2ebc4c"
PROBE = "605b49cf5a9f57fb29729c74ea88891a5aca7878916dc401793db0f47ff69c4f"
WAVES = {
    "thinlto-wave3": (
        "b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63",
        "87ea236a3630be1723a4da484667778997fee6e842c4eb7f9e405f73ffc5bbf1",
    ),
    "rust-vendor-wave5": (
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    ),
    "rust-vendor-wave6": (
        "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
        "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
    ),
    "rust-vendor-wave7": (
        "d6cad30da2061f2b50143d921e61de5daa906fd22b2ca37d76c6ef09da7409cf",
        "4c7fae17a7c5c7169fe90c8ebc067c687648b94776d6043b66a12facd237edd9",
    ),
}
ANCHOR = R["RAW"], 1886, 29
MISSING = R["CORE"], 75, 10
MESSAGE = b"index not found"


def sources(p, args):
    V["versions"](p, args)
    registry = args.registry.read_bytes()
    require(digest(registry) == REGISTRY and digest((PACKET / "probe.rs").read_bytes()) == PROBE, "pinned inputs")
    reg = {r["start"]: r for r in json.loads(registry)["windows"] if r["target"] == "node115"}
    p.rows, p.got_options = {}, {}
    files = sorted(args.probe.glob("indexmap_probe.indexmap_probe.*.rcgu.o"))
    require(files, "probe compiler objects")
    own, _ = T["objects"](files)
    p.symbols, _ = T["objects"]([f for crate in ("core", "alloc")
                                 for f in sorted(args.deps.glob(f"hl_w20_vd_bin*-*.{crate}-*.rcgu.o"))])
    p.symbols.update(own)
    # Bound this packet to table searches, slot erasure and swaps. No
    # application-level wrapper operand enters the placement algorithm.
    candidates = defaultdict(list)
    for name, (obj, sym) in sorted(own.items()):
        if sym["st_info"]["type"] != "STT_FUNC" or not any(s in name for s in ("indexmap3map", "hashbrown3raw")):
            continue
        if not any(s in name for s in ("4find17h", "11erase_index17h", "5entry17h", "16swap_remove_full17h")):
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        candidates[digest(raw)].append((obj, sym, raw))
    compiled, originals = {}, {}
    for wave, hashes in WAVES.items():
        src = PACKET.parent / ("RE-002-node115-" + wave + "-census")
        records, archive = [(src / file).read_bytes() for file in ("census.json", "bodies.bin")]
        require((digest(records), digest(archive)) == hashes, "pinned census " + wave)
        for index, old in enumerate(json.loads(records)["records"]):
            key = old["source_body_sha256"]
            if key not in candidates or old["crate"] not in ("hashbrown", "indexmap"):
                continue
            obj, sym, raw = candidates[key][0]
            refs = fields(obj, sym)
            # Only source methods with no unsolved direct method calls.
            if any(k not in (2, 9) for _, k, _, _ in refs):
                continue
            v = old["start"]
            row = reg[v]
            off = old["source_offset"]
            require(v not in p.rows and v + len(raw) == p.frames[v] == old["end"] == row["end"] and
                    old["target_body_sha256"] == row["target_body_sha256"] != key == row["source"]["body_sha256"] and
                    row["relocations"]["pointer"] == ["records", index, "relocations"] and
                    row["source"]["offset"] == off and archive[off:off+len(raw)] == raw, "source and FDE " + hex(v))
            layout = [(r["offset"], r["kind"], r["addend"], r["width"]) for r in old["relocations"]]
            require([(j, k, a, 4) for j, k, a, s in refs] == layout and sym["st_size"] == len(raw) and
                    not sym["st_value"] and all(a == -4 and raw[j:j+4] == bytes(4) for j,k,a,s in refs),
                    "complete section and unchanged relocation layout")
            compiled[key] = obj, sym, raw, refs
            originals[row["id"]] = dict(wave=wave, symbol=old["symbol"], versions=old["candidate_versions"],
                                        matches=len(candidates[key]))
            p.rows[v] = dict(row, alternate_id=row["id"])
    require(len(p.rows) == 11 and len(compiled) == 7, "four cohorts " + str([hex(v) for v in p.rows]))
    return compiled, originals

def literals(p, compiled, sets, edges):
    # Each core.rs location in this comparison is paired with a separate
    # .rodata argument. Test the location order against all disjoint pairs.
    places = sorted(t[MISSING] for t in sets.values() if MISSING in t)
    lit = set()
    for obj, _, _, refs in compiled.values():
        for _, k, _, s in refs:
            if k == 2:
                owner, t = p.resolve(obj, s)
                if owner.get_section(t["st_shndx"]).name.startswith(".rodata"):
                    value, opts = p.literal(owner, t)
                    require(value == MESSAGE, "compiled error message")
                    lit.add(tuple(opts))
    choices, = lit
    require(len(places) == len(choices) == 4, "distinct copies")
    ordered = dict(zip(places, sorted(choices), strict=True))
    witnesses = defaultdict(list)
    for q, fn, pos in edges[MISSING]:
        ops = G["N"]["disassemble"](p, fn)[1]
        if ops.get(q-7, ("",))[0] != "lea" or read(p.text, q-7, 3) != b"\x48\x8d\x3d":
            continue
        addr = q + struct.unpack("<i", read(p.text, q-4, 4))[0]
        require(addr == ordered[pos], "all observed pairs agree with order")
        witnesses[pos].append(dict(start=fn, message=q-7, location=q, literal=addr))
    require(len(witnesses) == 3, "one held-out message")
    residual, = set(places) - set(witnesses)
    remaining, = set(choices) - {w["literal"] for records in witnesses.values() for w in records}
    require(ordered[residual] == remaining, "assignment by elimination")
    return ordered, dict(pairs=ordered, witnesses=witnesses, residual=residual)


def erase_group(p, v, calls, external, components):
    # The descriptor cluster changes here. Cross-check via unrelated
    # methods called from the same outside function as the eraser.
    proof = {}
    disjoint = set()
    for caller in sorted({fn for q, fn in calls[v]}):
        direct, _ = G["N"]["disassemble"](p, caller)
        for callee in sorted(direct):
            if callee not in external:
                continue
            proof.setdefault(caller, []).append(dict(sibling=callee, calls=direct[callee],
                                                     references=external[callee], erase=direct[v]))
            disjoint.update(components[d] for q, d in external[callee])
    group, = disjoint
    require(len(proof) >= 3, "independent parent paths")
    return group, proof


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, originals = sources(p, args)
    previous = (args.vd / "windows.json").read_bytes()
    require(digest(previous) == R["CENSUS"], "excluded Wave 20 census")
    excluded = {w["start"]: w for w in json.loads(previous)["records"] if w["crate"] in ("hashbrown", "indexmap")}
    require(p.rows.keys().isdisjoint(excluded), "cohort disjointness")
    edges, external, calls, sets, groups, bridges, enclosed = V["A"]["groups"](p, R["PATHS"], excluded)
    messages, message_proof = literals(p, compiled, sets, edges)
    anchors = sorted(edges[ANCHOR])
    predicted, support, controls = {}, {}, []
    alternative = []
    for v, row in sorted(p.rows.items()):
        obj, sym, raw, refs = compiled[row["source"]["body_sha256"]]
        index = bisect_left(anchors, (v,))
        left, right = anchors[index-1:index+1]
        require(left[1] != right[1], "distinct outside FDEs")
        group = groups[right[2]]
        support[v] = dict(before=left, after=right, group=group)
        if left[2] != right[2]:
            require("erase_index" in sym.name, "unique boundary case")
            actual, support[v]["parents"] = erase_group(p, v, calls, external, groups)
            require(actual == group, "sibling evidence and following group agree")
        table = sets[group]
        msg = messages.get(table.get(MISSING))
        links = []
        for ref in refs:
            j, k, a, s = ref
            f = V["link"](p, obj, ref, table, msg, {})
            links.append(f)
            if f["role"] == "location":
                key = V["key_for"](p, obj, s)
                alternative.extend((v, j, a, other[key]) for other in sets.values()
                                   if key in other and other[key] != f["destination"])
            if f["role"] == "message":
                alternative.extend((v, j, a, addr) for addr in messages.values() if addr != msg)
        predicted[v] = links, []
    # All selections are fixed before reading the measured operand values.
    for v, row in p.rows.items():
        raw = compiled[row["source"]["body_sha256"]][2]
        target = read(p.text, v, len(raw))
        row["original_equal"] = sum(a == b for a, b in zip(raw, target, strict=True))
    for v, j, a, dst in alternative:
        value = struct.pack("<i", dst+a-v-j)
        require(value != read(p.text, v+j, 4), "wrong binding")
        controls.append(dict(id=p.rows[v]["id"], offset=j, other=dst, encoded=value.hex()))
    inputs = dict(baseline_sha256=REGISTRY, waves=WAVES, probe=PROBE, representatives=originals, lock=V["LOCK"],
                  messages=message_proof, brackets=support, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    summary = json.loads(result["partial-comparison.json"])
    require(not summary["rejected"] and not summary["records"] and not summary["untouched"] and
            len(json.loads(result["linked-comparison.json"])["records"]) == 11, "all predicted fields")
    linked = result["linked-code.bin"]
    require(len(linked) == 4868 and len(controls) == 398 and
            summary["all_fields"] == {"placed": 122, "relocations": 122, "unresolved": 0}, "full comparison")
    for record in json.loads(result["linked-comparison.json"])["records"]:
        v = int(record["id"].rsplit("-", 1)[1], 16)
        size, start = record["length"], record["offset"]
        target = read(p.text, v, size)
        body = bytearray(linked[start:start+size])
        require(body == target, "unmasked body " + hex(v))
        for i in range(size):
            body[i] ^= 1
            require(body != target, "single byte change")
            body[i] ^= 1
    print(S["TARGET"], "11 FDEs, 4868 bytes, 122 placements, 398 alternatives and 4868 bit flips rejected")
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
