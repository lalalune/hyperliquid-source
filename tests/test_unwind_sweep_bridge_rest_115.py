"""RE-002 #11364, RE-011 #3917: unwind records of matched bridge functions and two texts."""
import contextlib
import hashlib
import io
import json
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-bridge-rest"
sys.path[:0] = [str(ROOT / "tools"), str(PACKET)]
import unwind_registry  # noqa: E402


class UnwindSweepBridgeRest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = runpy.run_path(str(PACKET / "verify.py"))
        cls.compiled, cls.given = json.loads((PACKET / "compiled.json").read_text()), cls.tool["load"]()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-bridge-rest/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'after.rs', 'compiled.json', 'extract.py', 'offline.log', 'placing.py', 'results.tsv', 'routing/Cargo.lock', 'routing/Cargo.toml', 'routing/src/main.rs', 'steps.tsv', 'texts.bin', 'texts.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        self.tool["check"](self.compiled, self.given)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.tool["self_test"](self.compiled, self.given)
        self.assertIn("corrupted inputs refused", out.getvalue())

    def test_the_ledger_reads_the_rows(self):
        image = self.given[1]
        rows = [line.split("\t") for line in (PACKET / "results.tsv").read_text().splitlines()[1:]]
        merged = unwind_registry.import_ledgers(image, ROOT)
        for start, _, _, result, record, *_ in rows:
            va = int(start, 16)
            size = unwind_registry.frame_sizes(image.frame(va))
            unwind_registry.validate_unwind_record(dict(result=result, record=record, fde_bytes=size[0], lsda_bytes=size[1], evidence="x"), va, image)
            self.assertLessEqual(unwind_registry.RANK[merged[va]["result"]], unwind_registry.RANK[result], start)

    def test_texts_are_data_windows(self):
        texts = json.loads((PACKET / "texts.json").read_text())["records"]
        self.assertEqual([t["text"] for t in texts], ["enum UsdcRouting", "destination"])
        data = json.loads((ROOT / "research/data-windows.json").read_text())
        rows = list(data.get("data_windows", []))
        for shard in data["shards"]:
            rows += json.loads((ROOT / shard).read_text()).get("data_windows", [])
        for t in texts:
            address = int(t["address"], 16)
            row, = [w for w in rows if w["target"] == "node115" and w["address"] <= address and address + t["size"] <= w["address"] + w["size"]]
            self.assertEqual(self.given[0].read(address, t["size"]).decode(), t["text"])


if __name__ == "__main__":
    unittest.main()
