"""RE-001 #3911 #3912 #3913 #3917: do compiled operands hold what node #115 holds at the address they reach?"""
import hashlib
import json
import lzma
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-operand-content-audit"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import MOVES, ReplacedRows  # noqa: E402

SAME = "id", "target", "start", "end", "target_body_sha256"    # some of these windows changed owner before


def run(*args):
    return subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)


class OperandContentAudit(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_every_class_recomputes_and_controls_are_refused(self):
        done = run(PACKET / "audit.py", "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        refused = json.loads(done.stdout.split("controls refused: ")[1].splitlines()[0])
        for name in ("run of one letter", "flipped byte", "address moved by one", "Location line changed", "jump table entry moved",
                     "word of an object changed (lengths, lines, sizes)", "text behind a pointer changed"):
            self.assertGreater(refused[name], 50, name)

    def test_reused_bodies(self):
        done = run(PACKET / "reuse.py")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("the 4 known wrong transport copies are refused", done.stdout)

    def test_repaired_bodies_recompute_and_controls_are_refused(self):
        done = run(PACKET / "repair.py", "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        refused = json.loads(done.stdout.split("controls refused: ")[1])
        self.assertEqual(refused["run of x of the right length"], refused["a window moved by 16 bytes"])
        self.assertGreater(refused["another real text of the same length"], 10)

    def test_registry_rows_reach_these_bodies(self):
        records = json.loads((PACKET / "comparison.json").read_text())["records"]
        self.assertEqual((len(records), sum(r["raw_equal"] for r in records)), (310, 309))
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        for r in records:
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            self.assertEqual("relocations" in row, not r["raw_equal"])
            older = [x["source"]["path"] for x in chain.chain(row, SAME)][1:]
            self.assertTrue(any("debug-wave1-census" in p or "abci-rmp-serde-wave12" in p for p in older), r["id"])

    def test_the_repaired_rows_are_judged_by_their_new_source(self):
        doc = json.loads(lzma.decompress((PACKET / "evidence.json.xz").read_bytes()))
        records = json.loads((PACKET / "comparison.json").read_text())["records"]
        self.assertNotIn("never compiled", {f[3] for w in doc["windows"] for f in w["fields"]})

        # The repair predates the owner moves. Reconstruct the scope of this
        # audit from moves.tsv, independently of which evidence rows survived.
        moves = runpy.run_path(str(MOVES))["moves"]()
        audited = {"transport", "bridge", "fees", "action-wire"}
        windows = {w["start"]: w for w in doc["windows"]}
        outside = 0
        for r in records:
            start, owner = r["start"], r["component"]
            self.assertIn(owner, audited)
            move = moves.get(start)
            if move and move["verdict"] == "move":
                self.assertEqual((int(move["end"], 16), move["old_owner"], move["old_tag"], move["new_tag"]),
                                 (r["end"], owner, "", ""), r["id"])
                owner = move["new_owner"]
            if owner not in audited:
                self.assertNotIn(start, windows, r["id"])
                outside += 1
                continue

            w = windows[start]
            self.assertEqual((w["id"], w["end"], w["component"]), (r["id"], r["end"], owner))
            field, = (f for f in w["fields"] if f[0] == r["placed"]["offset"])
            self.assertEqual(field[3], "equal", r["id"])
            self.assertEqual(doc["contents"][field[1]], ["bytes", r["text"].encode().hex()], r["id"])
        self.assertEqual(outside, 12)

    def test_the_source_of_every_other_path_or_line_recomputes(self):
        done = run(PACKET / "locations.py", "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        first_party = [r.split("\t") for r in (PACKET / "locations.tsv").read_text().splitlines()[1:]]
        for r in first_party:
            if r[1].startswith(("base/", "l1/", "net_utils/")):
                self.assertIn("open", r[5], r[0])    # a probe with coordinates read from #115 does not settle a first-party place

    def test_no_less_is_recorded_than_in_the_first_run(self):
        counts = json.loads((PACKET / "counts.json").read_text())
        open_ = "not recorded in the evidence"
        everything = sum(c.get(open_, {"fields": 0})["fields"] for c in counts["fields"].values())
        joined = sum(c.get(open_, {"fields": 0})["fields"] for c in counts["fields_of_joined_windows"].values())
        # 16,655 in the first run; owners were moved later, so windows that joined the four components are counted apart
        self.assertLessEqual(everything - joined, 16655)


if __name__ == "__main__":
    unittest.main()
