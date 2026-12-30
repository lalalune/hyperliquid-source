"""RE-005 #3912 · owned-writer Liquidate arm and helper bindings."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", HERE.parent / "RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare
VA = 0x46db320
WINDOW_PREFIX = "node115-aw-owned-liquidate-"
arms.SPECS = {VA: ("Liquidate", "liquidate", 0x36b5b01, 1056, "4",
                   "defaultLiquidator LiquidateRequest Isolated asset LiquidateRequest Cross liquidator_to_assets")}
arms.CALLS = {0x41c6610: "write_str", 0x2eabb50: "to_hex_raw", 0x41a7820: "serialize_struct_variant",
              0x4128df0: "serialize_field", 0x4128080: "serialize_field", 0x43bd910: "do_reserve_and_handle"}


def rebuild(node, folder):
    image, start, sym, raw, rows = arms.candidate(folder / "4", "Liquidate")
    target = node.body(VA)
    assert len(raw) == len(target) == 1056
    metrics = compare(raw, target, rows)
    assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
    assert node.unwind(VA) == image.unwind(start)
    refs = arms.bindings(node, VA, rows, image, start)
    helpers = arms.helper_checks(folder, "4", node, refs, rows)
    by_target = {}
    for ref, row in zip(refs, rows):
        if "helper" not in ref:
            continue
        dest = int(ref.get("got_target", ref["target"]), 16)
        src = pc(image.body(start), start, row["offset"])
        if row["kind"] == 9:
            src = image.relative[src]
        assert by_target.setdefault(dest, src) == src
        h = helpers[row["symbol"].removeprefix(".text.")]
        assert digest(node.body(dest)) == h["target_sha256"]
        h.update(linked=hex(src), resolved=hex(dest), target_fde=hex(node.frames[dest]["fde"]))
        if h["compiled_length"] == h["target_length"]:
            assert not h["non_reloc_diffs"]
            assert compare(image.body(src), node.body(dest), h["relocations"])["relocation_qualified"]
            assert node.unwind(dest) == image.unwind(src)
            h.update(unwind=node.unwind(dest))
    assert set(by_target) == set(arms.CALLS)
    rec = dict(start=VA, end=VA+len(raw), name="Liquidate", tag="liquidate", profile="4",
               symbol=sym, source_offset=0, source_body_sha256=digest(raw),
               target_body_sha256=digest(target), target_fde=hex(node.frames[VA]["fde"]),
               caller=arms.caller(node, VA), unwind=node.unwind(VA), relocations=rows,
               bindings=refs, comparison=metrics, helpers=helpers)
    _, _, _, other, _ = arms.candidate(folder / "6", "Liquidate")
    assert len(other) == 1047
    return raw, dict(target_sha256=SHA, records=[rec],
                     controls=dict(six_units=dict(length=len(other), sha256=digest(other))))


def verify(node, blob, doc):
    assert node.frames[0x36b3f80]["end"] >= 0x36b5b6b
    arms.verify(node, blob, doc)
    rec, = doc["records"]
    gaps = {}
    assert len(rec["helpers"]) == 6
    for h in rec["helpers"].values():
        dest = int(h["resolved"], 16)
        assert h["target_sha256"] == digest(node.body(dest))
        assert h["target_fde"] == hex(node.frames[dest]["fde"])
        if h["compiled_length"] != h["target_length"]:
            gaps[dest] = h["compiled_length"], h["target_length"]
        else:
            assert h["unwind"] == node.unwind(dest) and not h["non_reloc_diffs"]
        print(hex(dest), arms.CALLS[dest], h["compiled_length"], h["target_length"],
              "extent mismatch" if dest in gaps else "relocation-qualified, CFI equal")
    assert gaps == {0x2eabb50: (558, 398), 0x41c6610: (650, 532), 0x43bd910: (127, 142)}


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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Three direct helpers match, three differ in length.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
