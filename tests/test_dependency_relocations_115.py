"""RE-002 #11389 #11390: relocation fields of registered dependency windows of node #115, one packet per wave.

Each wave packet fills the fields of windows with one dependency tag (RE-001-node115-relocation-engine) and keeps open every
field whose destination is a callee that the window's own packet compiled with another body (contradict.py).
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ITEMS / "RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

# packet: (windows, raw-equal windows, raw-equal bytes, fields, placed, fields kept open as contradicted)
WAVES = {
    "RE-002-i11390-rust-std-relocations-wave1": (653, 652, 287534, 5127, 5125, 0),
    "RE-002-i11390-rust-core-relocations-wave1": (3414, 3387, 872809, 17274, 17058, 99),
    "RE-002-i11390-rust-core-relocations-wave2": (3415, 3402, 1396166, 18865, 18635, 34),
    "RE-002-i11390-rust-alloc-relocations-wave1": (2580, 2437, 1937039, 21876, 21128, 100),
    "RE-002-i11390-rust-core-relocations-wave3": (3413, 3382, 1305637, 18335, 18095, 106),
    "RE-002-i11390-rust-alloc-relocations-wave2": (2591, 2541, 1684175, 21078, 20813, 107),
}
# Recomputing every field takes minutes for the large waves; these are small enough for the unit test.
RECOMPUTE = {"RE-002-i11390-rust-std-relocations-wave1"}


def load(path):
    return json.loads(path.read_text())


def contradict(packet):
    """The packet's own copy of contradict.py."""
    spec = importlib.util.spec_from_file_location("contradict_" + packet.name.replace("-", "_"), packet / "contradict.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DependencyRelocations(unittest.TestCase):
    def test_manifests(self):
        for name in WAVES:
            packet = ITEMS / name
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, file = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / file).read_bytes()).hexdigest(), digest, f"{name}/{file}")

    def test_summaries(self):
        for name, (windows, raw, raw_bytes, fields, placed, kept) in WAVES.items():
            s = load(ITEMS / name / "comparison.json")["summary"]
            self.assertEqual((s["windows"], s["raw_equal_windows"], s["raw_equal_bytes"], s["fields"], s["placed"]),
                             (windows, raw, raw_bytes, fields, placed), name)
            self.assertEqual(s["predicted_independently"] + s["read_from_115"], s["placed"], name)
            self.assertEqual(s["left_open"].get("contradicted", 0), kept, name)

    def test_fields_reaching_differing_callees_stay_open(self):
        for name, wave in WAVES.items():
            packet = ITEMS / name
            con, counts = contradict(packet).compute(packet)
            stored = load(packet / "contradicted.json") if (packet / "contradicted.json").exists() else {}
            self.assertEqual(con, stored, name)
            self.assertEqual(counts["fields_kept_open"], wave[5], name)
            pinned = {r["id"]: r["contradicted"] for r in load(packet / "previous.json")["windows"] if r.get("contradicted")}
            self.assertEqual(pinned, stored, name)

    def test_fields_are_recomputed_with_controls(self):
        for name in RECOMPUTE:
            packet = ITEMS / name
            before = (packet / "comparison.json").read_bytes(), (packet / "placed.bin").read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                engine.write(packet, True)
                done = engine.self_test(packet)
            self.assertEqual(((packet / "comparison.json").read_bytes(), (packet / "placed.bin").read_bytes()), before, name)
            self.assertEqual(done["flipped code byte refused"], WAVES[name][0], name)

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        for name in WAVES:
            rel = (ITEMS / name).relative_to(ROOT).as_posix() + "/placed.bin"
            for r in load(ITEMS / name / "comparison.json")["records"]:
                if not r["raw_equal"]:
                    continue
                row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == rel,
                                   ("id", "target", "start", "end", "target_body_sha256"))
                self.assertEqual(row["source"]["body_sha256"], r["source_body_sha256"], r["id"])


if __name__ == "__main__":
    unittest.main()
