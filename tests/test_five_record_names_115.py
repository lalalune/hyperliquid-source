"""RE-001 #3914 #3928 #3925 #3908: windows whose harness had another record or field name than #115, compiled with the name of #115."""
import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-five-record-names"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class FiveRecordNames(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'before.tsv', 'comparison.json', 'fields.tsv', 'harness.py', 'keep.sh', 'names.tsv', 'objects/global-votes-04.o.xz', 'objects/global-votes-06.o.xz', 'objects/global-votes-16.o.xz', 'objects/global-votes-40.o.xz', 'objects/info-api-00.o.xz', 'objects/json-b-10.o.xz', 'objects/json-b-14.o.xz', 'objects/json-b-18.o.xz', 'objects/p05-second-27.o.xz', 'objects/p05-second-30.o.xz', 'objects/p05-second-38.o.xz', 'objects/p05-second-41.o.xz', 'objects/p05-second-52.o.xz', 'objects/rmp-fields-02.o.xz', 'objects/trading-state-32.o.xz', 'objects/trading-state-50.o.xz', 'objects/trading-state-52.o.xz', 'objects/trading-state-62.o.xz', 'objects/wave20-11.o.xz', 'objects/wave20-14.o.xz', 'objects/wave20-31.o.xz', 'offline.log', 'placed.bin', 'repair.py', 'waiting.tsv', 'windows.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_bodies_recompute_and_controls_are_refused(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "repair.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("repaired names: 406", done.stdout)
        refused = json.loads(done.stdout.split("controls refused: ")[1])
        self.assertEqual(refused, {"a flipped byte outside the operands": 314, "a run of x of the right length": 406,
                                   "a window moved by 16 bytes": 157, "the old name of the harness": 406})

    def test_registry_rows_reach_these_bodies(self):
        records = json.loads((PACKET / "comparison.json").read_text())["records"]
        with (PACKET / "fields.tsv").open() as table:
            fields = {(int(r["window"], 16), int(r["operand"])) for r in csv.DictReader(table, delimiter="\t", quoting=csv.QUOTE_NONE)}
        self.assertEqual({(r["start"], o["offset"]) for r in records for o in r["placed"] if "repaired" in o}, fields)
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        self.assertEqual((len(records), len(fields)), (157, 406))
        with (PACKET / "waiting.tsv").open() as table:
            waiting = {r["window_id"]: int(r["start"], 16) for r in csv.DictReader(table, delimiter="\t")}
        self.assertEqual((len(waiting), sum(r["id"] in waiting for r in records)), (132, 132))
        for r in records:
            if r["id"] in waiting:  # proved by this packet, but the row belongs to other work and may still name the old body
                row = rows[r["id"]]
                self.assertEqual((waiting[r["id"]], row["start"], row["end"]), (r["start"], r["start"], r["end"]))
                continue
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertTrue(chain.compare(row)["raw_equal"])
            old = row["prior_candidate"]
            self.assertEqual((old["id"], old["target_body_sha256"], old.get("component"), old.get("dependency")),
                             (row["id"], row["target_body_sha256"], row.get("component"), row.get("dependency")))


if __name__ == "__main__":
    unittest.main()
