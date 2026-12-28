"""RE-001 #3911 #3912 #3913 #3917: do compiled operands hold what node #115 holds at the address they reach?"""
import hashlib
import json
import lzma
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-operand-content-audit"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

SAME = "id", "target", "start", "end", "target_body_sha256"    # some of these windows changed owner before


def run(*args):
    return subprocess.run([sys.executable, "-B", *map(str, args)], cwd=ROOT, capture_output=True, text=True)


class OperandContentAudit(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-operand-content-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.py', 'builds.tsv', 'builds/consts.py', 'builds/cross/cargo', 'builds/cross/env.sh', 'builds/cross/fakear', 'builds/cross/fakecc', 'builds/cross/fakeld', 'builds/cross/linux.toml', 'builds/cross/nm', 'builds/cross/rustc', 'builds/cross/sed', 'builds/hb.sh', 'builds/hlm.sh', 'builds/links.py', 'builds/lt.sh', 'builds/py/sitecustomize.py', 'builds/pycall.py', 'builds/step.sh', 'capture.py', 'comparison.json', 'counts.json', 'evidence.json.xz', 'expecting.o.xz', 'expecting.rs', 'findings.tsv.xz', 'lib.py', 'locations.py', 'locations.tsv', 'names.o.xz', 'names.tsv', 'names/Cargo.lock', 'names/Cargo.toml', 'names/src/lib.rs', 'names/src/main.rs', 'node.py', 'notable.tsv', 'offline.log', 'origin.py', 'placed.bin', 'records.py', 'redirect.py', 'repair.py', 'reuse.py', 'reuse.tsv', 'tags.json', 'texts.tsv'])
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
        records = {r["start"] for r in json.loads((PACKET / "comparison.json").read_text())["records"]}
        classes = {(w["start"], f[3]) for w in doc["windows"] for f in w["fields"]}
        self.assertNotIn("never compiled", {c for _, c in classes})
        # The audit covers the present windows of four components; a repaired one that moved to another owner left it.
        left = {w["start"] for w in byte_progress.load_registry(ROOT)["windows"]
                if w["component"] not in ("transport", "action-wire", "fees", "bridge")}
        self.assertLessEqual(records - left, {s for s, c in classes if c == "equal"})

    def test_the_source_of_every_other_path_or_line_recomputes(self):
        done = run(PACKET / "locations.py", "--check")
        self.assertEqual(done.returncode, 0, done.stderr)
        first_party = [r.split("\t") for r in (PACKET / "locations.tsv").read_text().splitlines()[1:]]
        for r in first_party:
            if r[1].startswith(("base/", "l1/", "net_utils/")):
                # a probe with coordinates read from #115 does not settle a first-party place; a matched function laid out there does
                self.assertTrue("open" in r[5] or "source-positions" in r[5], r[0])

    def test_no_less_is_recorded_than_in_the_first_run(self):
        counts = json.loads((PACKET / "counts.json").read_text())
        open_ = "not recorded in the evidence"
        everything = sum(c.get(open_, {"fields": 0})["fields"] for c in counts["fields"].values())
        joined = sum(c.get(open_, {"fields": 0})["fields"] for c in counts["fields_of_joined_windows"].values())
        # 16,655 in the first run; owners were moved later, so windows that joined the four components are counted apart
        self.assertLessEqual(everything - joined, 16655)


if __name__ == "__main__":
    unittest.main()
