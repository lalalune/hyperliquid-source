"""RE-004 #3913: the spot fill writer 0x3c10000, its compiled body, unwind data and filled relocation fields."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items"
BUILT, FILLED = WORK / "RE-004-i3913-fees-spot-volume", WORK / "RE-004-i3913-fees-spot-volume-relocations-final"
sys.path[:0] = [str(WORK / "RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

spec = importlib.util.spec_from_file_location("fees_spot_volume_compiled", BUILT / "compiled.py")
compiled = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiled)


class SpotVolume(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record, = json.loads((BUILT / "records.json").read_text())["records"]
        cls.result = json.loads((FILLED / "comparison.json").read_text())

    def test_manifests(self):
        for packet in (BUILT, FILLED):
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-spot-volume/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'compiled.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/src/ledger.rs', 'harness/l1/src/main.rs', 'harness/l1/src/outcomes.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot.rs', 'harness/l1/src/spot_meta.rs', 'harness/outside/Cargo.toml', 'harness/outside/src/lib.rs', 'offline.log', 'plan.json', 'records.json'])
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-spot-volume-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'windows.json', 'witnesses.json'])
            for line in (packet / "MANIFEST.sha256").read_text().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_check_and_controls(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            compiled.check()
        self.assertEqual(out.getvalue(), (BUILT / "offline.log").read_text())

    def test_locations(self):
        image, places = engine.Image(), {tuple(x["location"]) for x in self.record["relocations"] if "location" in x}
        self.assertEqual(places, {("l1/src/qtys/impl_ntl.rs", 682, 1), ("l1/src/qtys/mod.rs", 847, 1), ("l1/src/spot_meta.rs", 590, 25),
                                  ("/src/map.rs", 762, 26)})
        for x in self.record["relocations"]:
            if "location" in x:
                file, line, column = x["location"]
                moved = {**x, "location": [file, line + 1, column]}
                self.assertEqual(compiled.base.contents(image, self.record["start"], [moved]), (0, 1, 0))

    def test_nothing_from_the_node_in_the_source(self):
        for path in (BUILT / "harness").rglob("*"):
            if path.suffix in (".rs", ".toml", ".lock"):
                text = path.read_text()
                for word in ("include_bytes!", "include_str!", "registry+", "asm!"):
                    self.assertNotIn(word, text, path)

    def test_recomputed_fill_and_controls(self):
        s = self.result["summary"]
        self.assertEqual((s["left_open"], s["raw_equal_windows"], s["placed"]), ({}, s["windows"], s["fields"]))
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(FILLED, True)
            self.assertEqual(engine.self_test(FILLED)["flipped code byte refused"], 1)

    def test_registry_row(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows, r = ReplacedRows(ROOT, registry), {w["id"]: w for w in registry["windows"]}, self.result["records"][0]
        row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == FILLED.relative_to(ROOT).as_posix() + "/placed.bin",
                           ("id", "target", "start", "end", "target_body_sha256"))
        self.assertTrue(chain.compare(row)["raw_equal"])
        below = row["prior_candidate"]
        self.assertEqual(below["source"]["body_sha256"], self.record["source_body_sha256"])
        self.assertEqual(below["relocations"]["pointer"], ["records", 0, "relocations"])


if __name__ == "__main__":
    unittest.main()
