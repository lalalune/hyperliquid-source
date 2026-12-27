"""Compare Serde's original, partial and signed node #115 sections independently."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-serde-dispatch-references"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import runpy  # noqa: E402
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet
moved_back = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-function-owners/moved.py"))["restore"]  # the same for later moves


def digest(data):
    return sha256(data).hexdigest()


class DispatchReferences(unittest.TestCase):
    def test_sections(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        frames = {f["start"]: f["end"] for f in fde_extents(node)[1] if f["section"] == ".text"}
        sec = {s["name"]: s for s in sections(node)}
        shift = sec[".text"]["offset"] - sec[".text"]["address"]
        ro = sec[".rodata"]
        db = byte_progress.load_registry(ROOT)
        active = {w["id"]: w for w in vaults_before(db["windows"])}
        for name in ("linked-comparison.json", "linked-code.bin", "predictions.json"):
            f = PACKET / name
            self.assertEqual(digest(f.read_bytes()), db["evidence_sha256"][str(f.relative_to(ROOT))])
        report = json.loads((PACKET / "linked-comparison.json").read_bytes())
        proof = json.loads((PACKET / "predictions.json").read_bytes())
        linked = (PACKET / "linked-code.bin").read_bytes()
        self.assertEqual((len(report["records"]), len(linked), report["skipped"]), (599, 393492, []))
        source = {}
        for name, hashes in report["inputs"].items():
            path = PACKET.parent / name
            doc, blob = (path / "census.json").read_bytes(), (path / "bodies.bin").read_bytes()
            self.assertEqual([digest(doc), digest(blob)], hashes)
            for rec in json.loads(doc)["records"]:
                a, b, off = rec["start"], rec["end"], rec["source_offset"]
                self.assertNotIn(a, source)
                source[a] = rec, blob[off:off+b-a]
        self.assertEqual(len(source), 599)
        bound = {(k, name): va for k, name, va in proof["bindings"]["bindings"]}
        classes = Counter()
        byte_count = pending = initial = final = cells = 0
        for i, r in enumerate(report["records"]):
            w = active[r["id"]]
            while w["evidence"] != str((PACKET / "linked-comparison.json").relative_to(ROOT)):
                w = w["prior_candidate"]
            w, = moved_back([w])
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            a, b = r["start"], r["end"]
            self.assertEqual((a, b), (w["start"], w["end"]))
            self.assertEqual(frames[a], b)
            rec, raw = source.pop(a)
            self.assertEqual(w["prior_candidate"]["source"]["body_sha256"], digest(raw))
            self.assertEqual(digest(raw), r["unlinked_sha256"])
            self.assertEqual(r["source_offset"], byte_count)
            piece = linked[byte_count:byte_count+b-a]
            byte_count += b-a
            self.assertEqual(digest(piece), w["source"]["body_sha256"])
            self.assertEqual(digest(piece), r["source_body_sha256"])
            target = node[a+shift:b+shift]
            self.assertEqual(digest(target), r["target_body_sha256"])
            original = {f["offset"]: f for f in rec["relocations"]}
            check = bytearray(raw)
            for f in r["fields"]:
                at, kind, add = f["offset"], f["kind"], f["addend"]
                rel = original.pop(at)
                self.assertEqual((rel["kind"], rel["addend"], rel["width"]), (kind, add, 4))
                self.assertEqual(check[at:at+4], bytes(4))
                va = f["va"]
                if f["basis"] == "binding":
                    self.assertEqual(bound[kind, f["symbol"]], va)
                elif f["basis"] == "table":
                    tab, = [t for t in proof["switches"][str(i)] if [at, add] in t["refs"]]
                    self.assertEqual(tab["va"], va)
                else:
                    helper = proof["helpers"][f["helper"]]
                    self.assertEqual(helper["role"], f["basis"])
                    self.assertIn(va, helper["candidates"])
                    self.assertEqual(frames[va] - va, helper["length"])
                classes[f["basis"]] += 1
                struct.pack_into("<i", check, at, va+add-a-at)
                self.assertEqual(check[at:at+4], target[at:at+4])
                self.assertNotEqual(struct.pack("<i", va+8+add-a-at), target[at:at+4])
            self.assertEqual(check, piece)
            self.assertEqual(list(original.values()), r["relocations"])
            self.assertTrue(original)
            pending += len(original)
            cover = {j for at in original for j in range(at, at+4)}
            diff = {j for j, pair in enumerate(zip(piece, target, strict=True)) if pair[0] != pair[1]}
            self.assertTrue(diff and diff <= cover)
            self.assertTrue(all(piece[j] == raw[j] for j in cover))
            initial += sum(x == y for x, y in zip(raw, target, strict=True))
            final += len(piece) - len(diff)
            for table in proof["switches"].get(str(i), []):
                va = table["va"]
                image = b"".join(struct.pack("<i", a+v-va-4*j) for j, v in enumerate(table["cells"]))
                pos = va - ro["address"]
                self.assertTrue(0 <= pos <= ro["size"]-len(image))
                self.assertEqual(digest(image), table["sha256"])
                self.assertTrue(node.startswith(image, ro["offset"]+pos))
                self.assertFalse(node.startswith(image, ro["offset"]+pos+4))
                cells += len(table["cells"])
        self.assertFalse(source)
        self.assertEqual(classes, report["categories"])
        self.assertEqual((sum(classes.values()), pending, initial, final, cells),
                         (6457, 6995, 345395, 367715, 5790))
        trials = [t for group in proof["direct_shape_trials"].values() for t in group]
        self.assertEqual((len(trials), sum(t["observed"] != t["va"] for t in trials)), (41, 37))

    def test_enum_reader_placements(self):
        import runpy
        packet = PACKET.parent / "RE-002-node115-serde-enum-reader-placements"
        report = packet / "comparison.json"
        comparisons = runpy.run_path(str(packet / "replay.py"))["reconstruct"]()
        self.assertEqual(comparisons, json.loads(report.read_bytes()))
        registry = byte_progress.load_registry(ROOT)
        rows = {w["id"]: w for w in vaults_before(registry["windows"])}
        for i, record in enumerate(comparisons["records"]):
            w = rows[record["id"]]
            while w["evidence"] != str(report.relative_to(ROOT)):
                w = w["prior_candidate"]
            w, old = moved_back([w, w["prior_candidate"]])
            self.assertEqual(old["evidence"], str((PACKET / "linked-comparison.json").relative_to(ROOT)))
            self.assertEqual(old["source"]["body_sha256"], record["predecessor_sha256"])
            for key in ("id", "start", "end", "target_body_sha256", "dependency", "component"):
                self.assertEqual(w[key], old[key])
            self.assertEqual(w["source"]["body_sha256"], record["source_body_sha256"])
            self.assertEqual(w["source"]["offset"], record["source_offset"])
            self.assertEqual(w["source"]["path"], "research/work-items/RE-002-node115-serde-json-variant-link/"
                             + record["group"] + "-code.bin")
            if record["relocations"]:
                self.assertEqual(w["relocations"], dict(path=w["evidence"], pointer=["records", i, "relocations"]))
                self.assertNotEqual(w["source"]["body_sha256"], w["target_body_sha256"])
            else:
                self.assertIsNone(w["relocations"])
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
