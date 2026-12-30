"""RE-008 #3928: destinations of the relocation fields of the L1 vote step 0x3691520 and the link confirmation 0x469fe90."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-vote-and-link-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
ENGINE = ROOT / "research/work-items/RE-001-node115-relocation-engine"
sys.path[:0] = [str(ENGINE), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class StakingVoteAndLinkRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((PACKET / "comparison.json").read_text())
        cls.previous = json.loads((PACKET / "previous.json").read_text())["windows"]

    def test_manifests(self):
        for packet in (PACKET, ENGINE):
            lines = [line.split("  ") for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in lines:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-vote-and-link-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'operands.py', 'operands.tsv', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'witnesses.json'])
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-relocation-engine/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'engine.py', 'offline.log'])

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 10)

    def test_counts_and_open_fields(self):
        s = self.result["summary"]
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        self.assertEqual(s["fields"], s["placed"] + sum(s["left_open"].values()))
        self.assertEqual((s["windows"], s["fields"], s["placed"], s["predicted_independently"]), (2, 60, 60, 16))
        for r in self.result["records"]:
            self.assertEqual((r["raw_equal"], r["open"], r["relocations"]), (True, [], []), r["id"])

    def test_index_pins_match_the_shards(self):
        pins = json.loads((ROOT / engine.INDEX).read_text())["evidence_sha256"]
        for path in {r["shard"] for r in self.previous} & set(pins):
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pins[path], path)

    def test_operands_are_split_into_predicted_and_read(self):
        lines = [line.split("\t") for line in (PACKET / "operands.tsv").read_text().splitlines()]
        rows = [dict(zip(lines[0], line)) for line in lines[1:]]
        self.assertEqual(Counter((r["window"], r["basis"].split(":")[0]) for r in rows),
                         {("0x3691520", "predicted"): 10, ("0x3691520", "read"): 34, ("0x469fe90", "predicted"): 6, ("0x469fe90", "read"): 10})
        self.assertEqual(Counter(r["our_object"] for r in rows if r["basis"] == "read"), {"equal": 22, "stand-in": 8, "other-type": 8, "named": 3, "not-compared": 3})
        fields = [(hex(r["start"]), str(f[0]), "read" if f[6] == "read" else "predicted: " + f[6]) for r in self.result["records"] for f in r["fields"]]
        self.assertEqual([(r["window"], r["offset"], r["basis"]) for r in rows], fields)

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
