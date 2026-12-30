import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-decoder-links"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry


class ExchangeDecoderLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("exchange_decoder_links", PACKET / "rebuild.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.image = cls.mod.BASE.WITNESS.Image()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-decoder-links/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'comparison.json', 'extract.py', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py', 'symbols.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        document, output, _ = self.mod.build(self.image)
        self.assertEqual(json.dumps(document, separators=(",", ":")) + "\n", (PACKET / "comparison.json").read_text())
        self.assertEqual(output, (PACKET / "placed.bin").read_bytes())
        windows = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        for record in document["records"]:
            window = windows[record["id"]]
            while window and self.mod.REL not in window["evidence"]:
                window = window.get("prior_candidate")
            self.assertTrue(window, record["id"])
            self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])
            self.assertEqual(window["relocations"] is None, record["raw_equal"])

    def test_predictions_ignore_operands_in_scope(self):
        linker, symbols, windows, plans = self.mod.predictions(self.image)
        changed = copy.copy(self.image)
        text = bytearray(changed.text)
        for row, window in zip(symbols["windows"], windows):
            for field in row["fields"]:
                at = window["start"] + field["offset"] - changed.text_va
                text[at:at + 4] = bytes.fromhex("ffffff7f")
        self.assertNotEqual(bytes(text), changed.text)
        changed.text = bytes(text)
        self.assertEqual(self.mod.predictions(changed)[3], plans)
        fields = [f for row in symbols["windows"] for f in row["fields"]]
        crate, path, line, column = next(f["location"] for f in fields if "location" in f)
        self.assertTrue(linker.candidates({"location": [crate, path, line, column]}, 0))
        self.assertEqual(linker.candidates({"location": [crate, path, line + 1, column]}, 0), [])
        item = next(f for f in fields if "object" in f and linker.candidates(f, 0))
        self.assertEqual(linker.candidates({**item, "object": item["object"][:-2] + "5a"}, 0), [])


if __name__ == "__main__":
    unittest.main()
