"""RE-010 #3912: what the operands of the operation readers with the names of #115 reach, compiled and in #115."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-operation-variant-operands"
sys.path[:0] = [str(PACKET), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

spec = importlib.util.spec_from_file_location("operation_variant_operands", PACKET / "operands.py")
operands = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operands)


class OperationVariantOperands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = operands.load()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-operation-variant-operands/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'capture.py', 'captured.json.xz', 'judge.py', 'keep.sh', 'names.py', 'offline.log', 'operands.py', 'operands.tsv.xz', 'windows.txt'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_every_data_operand_and_controls(self):
        log = []
        count = operands.check(log.append)
        self.assertEqual(count["windows"], len(self.doc["windows"]))
        self.assertEqual(count["unwind equal"], count["windows"])
        for line in log:
            self.assertIn(line, (PACKET / "offline.log").read_text())
        done = operands.self_test(lambda line: None)
        self.assertGreater(done["former name refused"], 0)

    def test_a_former_name_stops_the_check(self):
        doc = copy.deepcopy(self.doc)
        text = json.dumps(doc["nodes"])
        name, was = b"VoteGlobalAction::QuarantineUser".hex(), b"VoteGlobalAction::A".hex()
        self.assertIn(name, text)
        doc["nodes"] = json.loads(text.replace(name, was))
        _, count = operands.judged(operands.engine.Image(), doc)
        self.assertGreater(count["data", operands.judge.DIFFERS], 0)

    def test_the_registry_rows_stand_on_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows, placed = ReplacedRows(ROOT, registry), {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}, {}
        for file in (operands.FIRST, operands.SECOND):
            if file.is_file():
                placed.update({r["start"]: file.parent.relative_to(ROOT).as_posix() + "/placed.bin" for r in json.loads(file.read_text())["records"]})
        for a, row in self.doc["windows"].items():
            top = chain.pinned(rows[int(a, 16)], lambda w: w["source"]["path"] == placed[int(a, 16)], ("id", "target", "start", "end", "target_body_sha256"))
            self.assertTrue(chain.compare(top)["raw_equal"], a)
            self.assertEqual(top["prior_candidate"]["source"]["body_sha256"], row[3], a)


if __name__ == "__main__":
    unittest.main()
