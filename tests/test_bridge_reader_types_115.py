"""RE-011 #3917: the bridge readers whose compiled element type had another name."""
import contextlib
import hashlib
import io
import json
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-reader-types"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests"), str(PACKET)]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class BridgeReaderTypes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = runpy.run_path(str(PACKET / "rebuild.py"))
        cls.records = json.loads((PACKET / "comparison.json").read_text())["records"]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-reader-types/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'builds.json', 'comparison.json', 'compiled.json', 'extract.py', 'offline.log', 'placed.bin', 'placing.py', 'rebuild.py', 'rows.json', 'vendored.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.tool["check"]()
            self.tool["self_test"]()
        self.assertIn("corrupted inputs refused", out.getvalue())
        self.assertTrue(all(r["raw_equal"] and r["unwind"] == "equal" for r in self.records))

    def test_the_type_name_is_compiled(self):
        """The operands that named another type before now read the text of #115 out of the compiled object."""
        compiled = {r["start"]: r for r in json.loads((PACKET / "compiled.json").read_text())}
        text = {**dict.fromkeys(("0x208da10", "0x3a346d0"), ("struct BridgeValidatorSet with 2 elements", 1512, 1679)),
                **dict.fromkeys(("0x20d0090", "0x3a8a1f0", "0x571d250"), ("struct BridgeValidatorSet with 2 elements", 287, 1997)),
                "0x47daad0": ("struct UserAndNonce with 2 elements", 41, 229)}
        fields = {(r["start"], f["offset"]): f for r in self.records for f in r["fields"]}
        for start, (name, *offsets) in text.items():
            for off in offsets:
                row = next(x for x in compiled[start]["relocations"] if x[0] == off)
                self.assertEqual(row[4][1][0][1], name)
                self.assertEqual(fields[start, off]["ground"], "content")

    def test_registry(self):
        registry = byte_progress.load_registry(ROOT)
        rows, chain = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}, ReplacedRows(ROOT, registry)
        wanted = {int(r["start"], 16): r for r in json.loads((PACKET / "rows.json").read_text())}
        for r in self.records:
            start = int(r["start"], 16)
            row = chain.pinned(rows[start], lambda w: w["source"]["path"] == REL + "/placed.bin", ())
            self.assertEqual((row["end"] - start, row["source"]["body_sha256"]), (r["size"], r["body_sha256"]))
            self.assertTrue(chain.compare(row)["raw_equal"])
            prior = wanted[start].get("replaces")
            self.assertEqual(row.get("prior_candidate", {}).get("id"), prior)


if __name__ == "__main__":
    unittest.main()
