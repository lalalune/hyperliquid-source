"""MessagePack bin-as-sequence readers of OutcomeSpec and Book in node #115 (issue 3920).

visit.py --write OBJDIR...  search the harness builds (harness, harness-book), write bodies.bin and census.json
visit.py --register        write the packet shard and pin the evidence digests
visit.py --verify [--rebuild OBJDIR...]

The object reader, operand checks and byte comparison are those of RE-008-alt-state-decoders/census.py. This file
selects the derived visit_seq over serde's SeqDeserializer<Copied<Iter<u8>>> and also requires, in #115, the
invalid_length text "struct <Name> with <N> elements" of the compiled type and the first-field text "tuple struct SideMap".
"""
import argparse
import hashlib
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
CRATE = "alt_state_decode"
VISITOR = re.compile(r"^<<" + CRATE + r"::exch::(OutcomeSpec|Book) as serde_core::de::Deserialize>::deserialize::__Visitor(<[^ ]*>)? "
                     r"as serde_core::de::Visitor>::visit_seq::<serde_core::de::value::SeqDeserializer<core::iter::adapters::copied::Copied<"
                     r"core::slice::iter::Iter<u8>>, rmp_serde::decode::Error>>$")
FIELDS = {"OutcomeSpec": 5, "Book": 8}
COMPONENT = {"OutcomeSpec": "dex-registry", "Book": "orderbook"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def str_operands(t, start, relocations):
    """Texts of the &str constants the window passes by reference (relocated {ptr, len} pairs in .data.rel.ro),
    and the expecting texts of the visitor vtables it passes."""
    out = []
    ro = t.sec[".rodata"]
    for r in relocations:
        field = int.from_bytes(t.read(start + r["offset"], 4), "little", signed=True)
        dest = start + r["offset"] + 4 + field
        p = t.rel.get(dest)
        if p is not None and ro[0] <= p < ro[0] + ro[2]:
            n = int.from_bytes(t.read(dest + 8, 8), "little")
            if 0 < n < 200:
                out.append(t.read(p, n))
        out += census.expecting(t, dest)
    return out


def found_in(t, objdirs):
    found = {}
    for d in objdirs:
        for a, rows in census.candidates(t, d, CRATE).items():
            found.setdefault(a, []).extend(rows)
    return found


def write(objdirs):
    t, hit = census.Target(), census.occupied()
    found = found_in(t, objdirs)
    flat = [f for a in sorted(found) for _, f in found[a]]
    names = dict(zip([f[0] for f in flat], census.demangle([f[0] for f in flat])))
    pool, windows, where, skipped = bytearray(), [], {}, {"registered": 0, "operand": 0, "text": 0}
    for a in sorted(found):
        rows = [(o, f) for o, f in found[a] if VISITOR.match(names[f[0]])]
        if not rows:
            continue
        if hit(a, t.fde[a]):
            skipped["registered"] += 1
            continue
        good = []
        for obj, fn in rows:
            counts, bad, text = census.operand_check(t, obj, fn, a)
            relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
            kind = VISITOR.match(names[fn[0]]).group(1)
            want = f"struct {kind} with {FIELDS[kind]} elements".encode()
            texts = str_operands(t, a, relocations)
            if bad:
                continue
            if want in texts and any(x.startswith(b"tuple struct SideMap") for x in texts):
                good.append((names[fn[0]], fn, counts, kind, relocations, want))
        if not good:
            skipped["text"] += 1
            continue
        name, fn, counts, kind, relocations, want = min(good, key=lambda g: g[0])
        body, target = fn[1], t.read(a, t.fde[a] - a)
        if body not in where:
            where[body] = len(pool)
            pool += body
        result = census.byte_progress.compare(body, target, relocations)
        assert result["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": COMPONENT[kind], "type": kind, "symbol": name[:400],
                        "invalid_length_text": want.decode(), "first_field_expecting": "tuple struct SideMap",
                        "offset": where[body], "body_sha256": sha(body), "target_body_sha256": sha(target),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "also": sorted({g[0][:400] for g in good} - {name[:400]}), "relocations": relocations})
    document = {"target_sha256": census.SHA, "crate": CRATE, "windows_total": len(windows),
                "bytes_total": sum(w["end"] - w["start"] for w in windows),
                "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(where),
                "not_selected": skipped, "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n")
    show(document)


def show(d):
    print(d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal", d["unique_bodies"], "bodies",
          d["not_selected"])
    for w in d["windows"]:
        print(hex(w["start"]), w["end"] - w["start"], w["component"], w["invalid_length_text"], w["raw_equal_bytes"])


def label(w):
    what = w["type"] if w["type"] == "OutcomeSpec" else "Book (8 fields, first a SideMap; other field types not fixed by the body)"
    return f"{what} MessagePack visit_seq over bin bytes, SeqDeserializer<Copied<Iter<u8>>> ({w['start']:#x})"


def register():
    plan, d = json.loads((HERE / "plan.json").read_text()), json.loads((HERE / "census.json").read_text())
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    shard = "research/byte-windows/" + plan["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        rows.append({"id": f"{plan['prefix']}{w['start']:x}", "label": label(w), "component": w["component"], "target": "node115",
                     "start": w["start"], "end": w["end"], "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "first-party clean-room rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":"), sort_keys=True) + "\n")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), sort_keys=True) + "\n")
    print("registered", len(rows), "in", shard)


def verify(objdirs=None):
    census.HERE = HERE
    d = census.verify(None)
    t = census.Target()
    if objdirs:
        fresh = found_in(t, objdirs)
        for w in d["windows"]:
            assert any(sha(f[1]) == w["body_sha256"] and not census.operand_check(t, o, f, w["start"])[1]
                       for o, f in fresh.get(w["start"], ())), "rebuild does not reproduce " + hex(w["start"])
    for w in d["windows"]:
        m = VISITOR.match(w["symbol"])
        assert m and m.group(1) == w["type"], hex(w["start"])
        texts = str_operands(t, w["start"], w["relocations"])
        assert w["invalid_length_text"].encode() in texts, hex(w["start"])
        assert any(x.startswith(b"tuple struct SideMap") for x in texts), hex(w["start"])
    if objdirs:
        print("rebuild reproduces", len(d["windows"]), "windows")
    show(d)
    return d


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR", nargs="+")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR", nargs="+")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        verify(a.rebuild)
