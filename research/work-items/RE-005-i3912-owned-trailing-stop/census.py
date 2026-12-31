"""RE-005 #3912 · owned TrailingStopOrder arm and helper bindings."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
VA = 0x46d3950
NAME = "TrailingStopOrder"
TAG = "trailingStop"
WINDOW_PREFIX = "node115-aw-owned-trailing-stop-"
arms.SPECS = {VA: (NAME, TAG, 0x36b688a, 1104, "18",
                   "reduceOnly retracement RetracementWire px RetracementWire pct")}
arms.CALLS = {0x41c6610: "write_str", 0x3d51450: "write_uint", 0x3d52310: "to_u8",
              0x4199740: "serialize_bool", 0x41a9150: "serialize_newtype_variant",
              0x471b5e0: "serialize_field", 0x43bd910: "do_reserve_and_handle"}


def rebuild(node, folder, plain):
    image, start, sym, raw, rows = arms.candidate(folder / "18", NAME)
    target = node.body(VA)
    assert len(raw) == len(target) == 1104
    metrics = compare(raw, target, rows)
    assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
    assert node.unwind(VA) == image.unwind(start)
    refs = arms.bindings(node, VA, rows, image, start)
    helpers = arms.helper_checks(folder, "18", node, refs, rows)
    for row, ref in zip(rows, refs):
        if "helper" not in ref:
            continue
        h = helpers[row["symbol"].removeprefix(".text.")]
        dst = int(ref["target"], 16)
        src = pc(image.body(start), start, row["offset"])
        assert h.setdefault("linked", hex(src)) == hex(src)
        h.update(target_fde=hex(node.frames[dst]["fde"]), target_lsda=node.frames[dst]["lsda"],
                 compiled_lsda=image.frames[src]["lsda"], linked_sha256=digest(image.body(src)))
        if h["compiled_length"] == h["target_length"]:
            assert not h["non_reloc_diffs"]
            assert compare(image.body(src), node.body(dst), h["relocations"])["relocation_qualified"]
            assert node.unwind(dst) == image.unwind(src)
            h.update(unwind=node.unwind(dst))
    rec = dict(start=VA, end=VA+len(raw), name=NAME, tag=TAG, profile="18",
               symbol=sym, source_offset=0, source_body_sha256=digest(raw),
               target_body_sha256=digest(target), target_fde=hex(node.frames[VA]["fde"]),
               caller=arms.caller(node, VA), unwind=node.unwind(VA), relocations=rows,
               bindings=refs, comparison=metrics, helpers=helpers)
    # The private LLVM import suffix can vary with the build path. Require
    # unique resolution and byte checks under its full name before removing it.
    marker, = [row for row in rows if "Marker5to_u8" in row["symbol"]]
    original = marker["symbol"]
    key, sep, suffix = original.rpartition(".llvm.")
    assert sep and suffix.isdecimal() and key not in helpers
    print("resolved import", original)
    marker["symbol"] = key
    helpers[key] = helpers.pop(original)
    twins = [h for h in helpers.values() if h["target"] == "0x41a9150"]
    assert len(twins) == 2 and twins[0] == twins[1]
    _, _, _, other, _ = arms.candidate(plain, NAME)
    assert len(other) == 1015
    controls = dict(derived=dict(length=len(other), sha256=digest(other)))
    return raw, dict(target_sha256=SHA, records=[rec], controls=controls)


def verify(node, blob, doc):
    assert node.frames[0x36b3f80]["end"] >= 0x36b68f4
    arms.verify(node, blob, doc)
    rec, = doc["records"]
    gaps = {}
    assert {int(h["target"], 16) for h in rec["helpers"].values()} == set(arms.CALLS)
    for h in rec["helpers"].values():
        dest = int(h["target"], 16)
        assert h["target_sha256"] == digest(node.body(dest))
        assert h["target_fde"] == hex(node.frames[dest]["fde"])
        assert h["target_lsda"] == node.frames[dest]["lsda"]
        if h["compiled_length"] != h["target_length"]:
            gaps[dest] = h["compiled_length"], h["target_length"]
        else:
            assert h["unwind"] == node.unwind(dest) and not h["non_reloc_diffs"]
        print(hex(dest), arms.CALLS[dest], h["compiled_length"], h["target_length"],
              "extent mismatch" if dest in gaps else "relocation-qualified, CFI equal")
    assert gaps == {0x3d51450: (926, 901)}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Owned tagged rmp {r['name']}Action::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Six of seven distinct helpers qualify. Unsigned writer length gap.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=4)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, x, b, y = args.builds
        blob, doc = rebuild(node, a, x)
        assert (blob, doc) == rebuild(node, b, y)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text()))
    verify(node, bodies.read_bytes(), json.loads(census.read_text()))
