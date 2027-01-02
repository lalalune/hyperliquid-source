"""p08 copy of RE-001-node115-fam-a-type-drop-glue/match.py (shard and id prefix changed; Book label).

Compare the compiled drop glue with every uncompared .text FDE of node #115 and register what holds up.

match.py OBJECT_DIR [--register] [--shapes FILE]

OBJECT_DIR holds the post-ThinLTO objects of the harness. A body is kept for an FDE when
  1. it has the length of the complete FDE and every byte outside the recorded relocation fields is equal;
  2. no relocation to data, to an import or to an allocator function is contradicted;
  3. every direct callee field leads to an FDE start (or to a PLT entry or a registered allocator function).
Each callee is then compared as well. "equal": its compiled body equals the destination outside relocation fields.
"differs": it does not, so the type arguments of that window are a layout-equivalent representative.
A window with such a callee is only kept when it belongs to a start address listed in --shapes.
Relocation values are read from the target and checked, never written into the compiled bodies."""
import bisect, collections, hashlib, json, sys
from pathlib import Path
from relobj import members, strip, demangle
from relnode import ROOT, Node, Linker
from byte_progress import compare, load_registry

HERE = Path(__file__).resolve().parent
REL = str(HERE.relative_to(ROOT))
SHARD = "research/byte-windows/rust-core-p08-book-drop.json"
PREFIX = "node115-p08-book-drop-"
MIN = 60


def sha(b): return hashlib.sha256(b).hexdigest()


def main():
    node = Node(); objs = list(members(sys.argv[1])); lk = Linker(node, objs)
    own = {int(x.split()[0], 16) for x in (HERE / "starts.txt").read_text(encoding="utf-8").split("\n") if x.strip()}
    reg = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    iv = sorted((w["start"], w["end"]) for w in reg); st = [x[0] for x in iv]

    def free(a, b):
        i = bisect.bisect_right(st, a)
        return not ((i and iv[i - 1][1] > a) or (i < len(iv) and iv[i][0] < b))
    bl = collections.defaultdict(list); taken = collections.defaultdict(list)
    for a, b in node.fde.items(): (bl if free(a, b) else taken)[b - a].append(a)
    hits = collections.defaultdict(list); seen = set(); nf = 0; controls = set()
    for ob in objs:
        for k, nm, body, rels in ob.funcs():
            if "drop_in_place" not in nm and "core..ops..drop..Drop" not in nm: continue
            nf += 1; n = len(body)
            if n < 8 or not (bl[n] or taken[n]): continue
            m = bytearray(body)
            for o, *_ in rels: m[o:o + 4] = bytes(4)
            key = (strip(nm), bytes(m))
            if key in seen: continue
            seen.add(key)
            for va in taken[n]:
                if va not in controls and lk.fields(body, rels, va)[0] is not None: controls.add(va)
            for va in bl[n]:
                rows, why = lk.fields(body, rels, va)
                if rows is None: continue
                res = []
                for r, s, d, slot in rows:
                    oc, dt = lk.resolve(ob, s, d, slot, 0, r["addend"])
                    if oc == "unverified" and nm and ob.sym[s][0] in ("_Unwind_Resume", "rust_eh_personality"): pass
                    res.append((r, oc, dt, d))
                bad = [x for x in res if x[1] == "differs" and not x[2].startswith("callee ")]
                cal = [x for x in res if x[1] == "differs" and x[2].startswith("callee ")]
                if bad or any(x[3] not in node.fde for x in cal): continue
                hits[va].append((len(cal), sum(x[1] == "unverified" for x in res), demangle(nm), body, res))
    blob = b""; at = {}; recs = []
    for va in sorted(hits):
        h = sorted(hits[va], key=lambda x: x[:3]); c, u, name, body, res = h[0]
        if (c or len(body) < MIN) and va not in own: continue
        if c and len(body) < MIN: continue
        names = sorted({x[2] for x in h if not x[0]})
        if body not in at: at[body] = len(blob); blob += body
        tgt = node.at(va, len(body)); rows = [r for r, *_ in res]; cmp = compare(body, tgt, rows)
        assert cmp["relocation_qualified"], hex(va)
        recs.append({"start": va, "end": va + len(body), "type": name, "consistent_types": len(names), "callees_that_differ": c,
            "unverified_fields": u, "source_offset": at[body], "source_body_sha256": sha(body), "target_body_sha256": sha(tgt),
            "raw_equal_bytes": cmp["raw_equal_bytes"], "relocations": rows,
            "resolution": [[r["offset"], oc, dt, hex(d)] for r, oc, dt, d in res]})
    size = lambda f: (sum(1 for r in recs if f(r)), sum(r["end"] - r["start"] for r in recs if f(r)))
    s = {"drop_functions_compiled": nf, "registered_windows_reproduced_as_controls": len(controls), "windows": size(lambda r: 1)[0],
         "bytes": size(lambda r: 1)[1], "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in recs),
         "no_contradicted_callee": size(lambda r: not r["callees_that_differ"]), "representative_type": size(lambda r: r["callees_that_differ"]),
         "distinct_bodies": len(at)}
    print(json.dumps(s, indent=1))
    if "--register" not in sys.argv: return
    doc = {"schema_version": 1, "target_sha256": sha(node.d), "rustc": "1.95.0 (59807616e 2026-04-14)", "summary": s, "captured_binary_executed": False, "records": recs}
    (HERE / "bodies.bin").write_bytes(blob); (HERE / "windows.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    ws = []
    for i, r in enumerate(recs):
        note = ""
        if r["callees_that_differ"]:
            note = " [layout-equivalent representative type: %d direct callee(s) of the compiled body differ from the destination]" % r["callees_that_differ"]
        elif r["consistent_types"] > 1: note = " [one of %d harness types with this body and equal callees]" % r["consistent_types"]
        name = r["type"].replace("fam_a_decode::", "").replace("alt_state_decode::", "")
        if name.startswith("core::ptr::drop_in_place<book::Book<"): name = "core::ptr::drop_in_place<book::Book<M>> (compiled as Book<PerpMarket>; Book<SpotMarket> has the same body)"
        ws.append({"id": PREFIX + "%x" % r["start"], "label": "%s (0x%x)%s" % (name if len(name) < 260 else name[:260] + "...", r["start"], note),
            "component": "foundation", "dependency": "rust-core", "target": "node115", "start": r["start"], "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 post-ThinLTO object (fam-a state type library with the node BookUserState row size)",
            "boundary_basis": "Complete .eh_frame .text FDE of equal length; every byte outside the recorded relocation fields is equal",
            "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":")) + "\n", encoding="utf-8")
    p = ROOT / "research/byte-windows.json"; g = json.loads(p.read_text(encoding="utf-8"))
    if SHARD not in g["shards"]: g["shards"].append(SHARD)
    for f in ("windows.json", "bodies.bin"): g["evidence_sha256"][REL + "/" + f] = sha((HERE / f).read_bytes())
    p.write_text(json.dumps(g, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__": main()
