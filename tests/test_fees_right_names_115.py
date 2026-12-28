"""RE-004 #3913: decoder windows of fee and builder records with the type names of #115, and their filled relocation fields."""
import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
BUILT, FILLED = WORK / "RE-004-i3913-fees-right-names", WORK / "RE-004-i3913-fees-right-names-relocations-final"
sys.path[:0] = [str(WORK / "RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

spec = importlib.util.spec_from_file_location("fees_right_names_census", BUILT / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class RightNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((BUILT / "records.json").read_text())["records"]
        cls.result = json.loads((FILLED / "comparison.json").read_text())

    def test_manifests(self):
        for packet in (BUILT, FILLED):
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-right-names/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.py', 'keep-objects.sh', 'names.py', 'offline.log', 'plan.json', 'records.json'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-right-names-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'windows.json', 'witnesses.json'])
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_checks_and_controls(self):
        for name in ("census.py",):
            out = subprocess.run([sys.executable, "-B", str(BUILT / name), "--check"], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn(out.stdout.strip().splitlines()[-1], (BUILT / "offline.log").read_text())

    def test_the_former_names_are_refused(self):
        image, seen = engine.Image(), set()
        for r in self.records:
            for x in r["relocations"]:
                old = json.dumps(x)
                for new, former in ((b"SubBuilder", b"BuilderShare"), (b"MmFees", b"S2"), (b"VipFees", b"Tier"), (b"FeeTiers", b"Fees")):
                    changed = old.replace(new.hex(), former.hex())
                    if changed != old:
                        self.assertEqual(census.base.contents(image, r["start"], [x]), (1, 0, 0))
                        self.assertEqual(census.base.contents(image, r["start"], [json.loads(changed)])[1], 1, hex(r["start"]))
                        seen.add(r["start"])
        self.assertGreaterEqual(len(seen), 9)

    def test_same_windows_and_nothing_left_open(self):
        self.assertEqual([r["start"] for r in self.records], [r["start"] for r in self.result["records"]])
        s = self.result["summary"]
        self.assertEqual((s["left_open"], s["raw_equal_windows"], s["placed"]), ({}, s["windows"], s["fields"]))
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])

    def test_recomputed_fill_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(FILLED, True)
            done = engine.self_test(FILLED)
        self.assertEqual(done["flipped code byte refused"], len(self.records))

    def test_registry_rows(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}
        same = ("id", "target", "start", "end", "target_body_sha256")  # an owner change keeps the body
        for i, (r, built) in enumerate(zip(self.result["records"], self.records)):
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == FILLED.relative_to(ROOT).as_posix() + "/placed.bin", same)
            self.assertEqual(row["source"]["body_sha256"], r["source_body_sha256"])
            self.assertTrue(chain.compare(row)["raw_equal"])
            below = row["prior_candidate"]
            self.assertEqual(below["source"]["body_sha256"], built["source_body_sha256"])
            self.assertEqual(below["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertIn("prior_candidate", below)


if __name__ == "__main__":
    unittest.main()
