"""RE-008 #3928: destinations of the relocation fields of the last masked staking windows."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
ENGINE = ROOT / "research/work-items/RE-001-node115-relocation-engine"
sys.path[:0] = [str(ENGINE), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class StakingRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((PACKET / "comparison.json").read_text())
        cls.previous = json.loads((PACKET / "previous.json").read_text())["windows"]

    def test_manifests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'witnesses.json'])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-relocation-engine/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'engine.py', 'offline.log'])
        for packet in (PACKET, ENGINE):
            lines = [line.split("  ") for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in lines:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 20)

    def test_counts_and_open_fields(self):
        s = self.result["summary"]
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        self.assertEqual(s["fields"], s["placed"] + sum(s["left_open"].values()))
        self.assertEqual((s["windows"], s["fields"], s["placed"], s["predicted_independently"]), (12, 1133, 1133, 77))
        for r in self.result["records"]:
            self.assertEqual((r["raw_equal"], r["open"], r["relocations"]), (True, [], []), r["id"])

    def test_index_pins_match_the_shards(self):
        pins = json.loads((ROOT / engine.INDEX).read_text())["evidence_sha256"]
        for path in {r["shard"] for r in self.previous} & set(pins):
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pins[path], path)

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        old = {r["id"]: r for r in self.previous}
        for r in self.result["records"]:
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            self.assertEqual(bool(row.get("relocations")), bool(r["relocations"]))
            self.assertEqual(row["prior_candidate"]["source"], old[r["id"]]["source"])


if __name__ == "__main__":
    unittest.main()
