"""RE-005 #3912. Verify the owned MessagePack SendToEvmWithData arm."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "gov", HERE.parent / "RE-005-i3912-owned-gov/census.py")
gov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gov)
arms = gov.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

VA = 0x44cac50
DATA = 0x44f6e80
NAME = "SendToEvmWithData"
WINDOW_PREFIX = "node115-aw-owned-send-"
arms.SPECS = {VA: (NAME, "sendToEvmWithData", 0x36b4749, 1214, "17",
                   "signatureChainId hyperliquidChain amount sourceDex destinationRecipient gasLimit nonce")}
del arms.CALLS[0x3c31230]
arms.CALLS.update(dict.fromkeys((0x44fb2f0, 0x44fb0c0, 0x44fb870, 0x44fab50, DATA),
                                "serialize_field"))


def rebuild(node, folder):
    image, start, sym, raw, rows = arms.candidate(folder / "17", NAME)
    target = node.body(VA)
    assert len(raw) == len(target) == 1214
    metrics = compare(raw, target, rows)
    assert metrics["relocation_qualified"] and compare(image.body(start), target, rows)["relocation_qualified"]
    assert node.unwind(VA) == image.unwind(start)
    refs = arms.bindings(node, VA, rows, image, start)
    rec = dict(start=VA, end=VA+len(raw), name=NAME, tag="sendToEvmWithData", profile="17",
               symbol=sym, source_offset=0, source_body_sha256=digest(raw),
               target_body_sha256=digest(target), target_fde=hex(node.frames[VA]["fde"]),
               caller=arms.caller(node, VA), unwind=node.unwind(VA), relocations=rows,
               bindings=refs, comparison=metrics,
               helpers=gov.helper_checks(folder, "17", node, refs, rows, NAME, DATA))
    _, _, _, control, rels = arms.candidate(folder / "control", NAME)
    diff = compare(control, target, rels)["non_relocation_difference_offsets"]
    assert diff == [714, 715], diff
    # An arm can match but forward to a different data writer.
    old, entry, _, plain, rel = arms.candidate(folder / "15", NAME)
    assert plain == raw
    field = next(r for r in refs if r["target"] == hex(DATA))
    other = pc(old.body(entry), entry, field["offset"])
    assert len(old.body(other)) == 174
    assert any(r == dict(field, compiled_length=174) for r in arms.bindings(node, VA, rel, old, entry))
    return raw, dict(target_sha256=SHA, records=[rec], controls=dict(
        plain_sha256=digest(plain), plain_data_length=len(old.body(other)),
        plain_data_sha256=digest(old.body(other)), derived_sha256=digest(control), differences=diff,
        derived=control[714:721].hex(), inline=raw[714:721].hex(), target=target[714:721].hex()))


def verify(node, blob, doc):
    assert node.frames[0x36b3f80]["end"] >= 0x36b47b3
    arms.verify(node, blob, doc)
    rec, = doc["records"]
    assert set(rec["helpers"]) == set(map(hex, arms.CALLS))
    for key, h in rec["helpers"].items():
        dest = int(key, 16)
        assert h["target_sha256"] == digest(node.body(dest))
        assert h["unwind"] == node.unwind(dest)
        assert h["comparison"]["relocation_qualified"]
        assert len(h["edges"]) == len(h["relocations"])
        print(key, arms.CALLS[dest], h["length"], "B, CFI OK, object sizes", h["object_lengths"])
    data = rec["helpers"][hex(DATA)]
    body = bytes.fromhex(data["object_hex"])
    target = node.body(DATA)
    assert len(body) == len(target) == 190
    assert data["target_fde"] == hex(node.frames[DATA]["fde"])
    assert digest(body) == data["object_sha256"]
    assert compare(body, target, data["relocations"]) == data["comparison"]
    assert [r['offset'] for r in data["relocations"]] == [68, 86, 119, 167]
    assert node.read(0x7db279, 11) == b"Unvalidated"
    for edge, va in zip(data["edges"], (0x7db279, 0x41a1c10, 0x43bd910, 0x43bd910)):
        assert pc(target, DATA, edge["offset"]) == va == int(edge["node"], 16)
    assert data["edges"][1]["target_length"] == data["edges"][1]["compiled_length"] == 457
    print("data writer", data["target_fde"], "174/190 raw, Unvalidated and three code destinations checked")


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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. All ten direct helpers checked separately.",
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
