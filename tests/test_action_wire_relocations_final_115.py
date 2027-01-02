"""RE-010 #3912: the last relocation fields of the action-wire windows, in address slices."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "research/work-items/RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

IDENTITY = ("id", "target", "start", "end", "target_body_sha256")  # an owner may change later; these packets do not claim one
PACKETS = sorted((ROOT / "research/work-items").glob("RE-010-i3912-action-wire-*-relocations-final"))


class ActionWireRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous = {p.name: json.loads((p / "previous.json").read_text(encoding='utf-8'))["windows"] for p in PACKETS}
        cls.result = {p.name: json.loads((p / "comparison.json").read_text(encoding='utf-8')) for p in PACKETS}

    def test_manifests(self):
        self.assertTrue(PACKETS)
        for packet in PACKETS:
            for line in (packet / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, packet.name + "/" + name)

    def test_recomputed_results(self):
        for packet in PACKETS:
            with contextlib.redirect_stdout(io.StringIO()):
                engine.write(packet, True)

    def test_corruption_controls(self):
        packet = next(p for p in PACKETS if "named-copies" in p.name)
        with contextlib.redirect_stdout(io.StringIO()):
            done = engine.self_test(packet)
        self.assertEqual(done["flipped code byte refused"], len(self.previous[packet.name]))
        for kind in ("moved destination refused (function)", "wrong relocation type refused", "shifted field offset refused"):
            self.assertGreater(done[kind], 20, kind)

    def test_every_selected_window_is_filled_and_slices_are_disjoint(self):
        seen = set()
        for name, result in self.result.items():
            s = result["summary"]
            self.assertEqual((s["fields"], s["left_open"]), (s["placed"], {}), name)
            self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"], name)
            starts = {r["start"] for r in result["records"]}
            self.assertEqual(len(starts), s["windows"])
            if "named-variants-2" in name:  # it gives windows of the slices another body
                self.assertTrue(all("-relocations-final/placed.bin" in r["prior_candidate"]["source"]["path"] for r in self.previous[name]))
            else:
                self.assertFalse(starts & seen)
                seen |= starts
            self.assertTrue(all(r["raw_equal"] and r["fields"] and not r["open"] for r in result["records"]))
            left_out = {int(start, 16) for _, start, _ in json.loads((ROOT / "research/work-items" / name / "packet.json").read_text(encoding='utf-8'))["excluded"]}
            self.assertFalse(starts & left_out)

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        for name, result in self.result.items():
            old = {r["id"]: r for r in self.previous[name]}
            path = "research/work-items/%s/placed.bin" % name
            for r in result["records"]:
                row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == path, IDENTITY)
                self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
                self.assertTrue(chain.compare(row)["raw_equal"], r["id"])
                self.assertNotIn("relocations", row)
                self.assertEqual(row["prior_candidate"]["source"], old[r["id"]]["source"])

    def load(self, name):
        path = ROOT / ("research/work-items/RE-010-i3912-action-wire-%s-relocations-final/rebuild.py" % name)
        spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
        packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packet)
        return packet

    def test_right_callees(self):
        packet = self.load("right-callees")
        self.assertEqual(packet.proof(lambda line: None), 6)
        real = packet.record

        def other_size(start):
            rec = json.loads(json.dumps(real(start)))
            for ref in rec.get("references", []):
                ref["direct"]["source_bytes"] += 1
            return rec
        with self.assertRaisesRegex(ValueError, "0x5a2fe40.*compiled callee is not the one"):
            packet.proof(lambda line: None, other_size)
        with self.assertRaisesRegex(ValueError, "0x53c9970\\+104"):
            packet.proof(lambda line: None, lambda start: {**real(start), "references": [], "rodata_anchors": ["CreateSubAccountAction", "code"]}
                         if start == 0x53C9970 else real(start))

    def test_named_variants_name_what_node_115_names(self):
        second = self.load("named-variants-2")
        self.assertEqual((second.texts(lambda line: None), len(second.RECORDS)), (129, 25))
        packet = self.load("named-variants")
        records = packet.RECORDS
        self.assertEqual(packet.texts(lambda line: None), sum(len(r["texts"]) for r in records))
        first = next(r for r in records if any("VoteGlobalAction::" in t for _, t in r["texts"].values()))
        off = next(o for o, (_, t) in first["texts"].items() if "VoteGlobalAction::" in t)
        kind, text = first["texts"][off]
        first["texts"][off] = [kind, text.replace("VoteGlobalAction::", "VoteGlobalAction::X")]
        with self.assertRaisesRegex(ValueError, "%#x\\+%s: the compiled body has" % (first["start"], off)):
            packet.texts(lambda line: None)

    def test_named_copies_hold_the_texts_of_node_115(self):
        packet = self.load("named-copies")
        self.assertEqual(packet.texts(lambda line: None), 24)
        real = packet.constants
        packet.constants = lambda start: {off: (kind, want.replace("6e616d65", "636f6465") if kind == "bytes" else want)
                                          for off, (kind, want) in real(start).items()}  # "code" for "name", the text of the replaced body
        with self.assertRaisesRegex(ValueError, "0x46d3550\\+104"):
            packet.texts(lambda line: None)


if __name__ == "__main__":
    unittest.main()
