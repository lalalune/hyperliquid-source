"""RE-012 #3927: the plain texts of node-runtime in node #115, as data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-text-literals"
spec = importlib.util.spec_from_file_location("text_literals_i3927", PACKET / "literals.py")
literals = importlib.util.module_from_spec(spec)
spec.loader.exec_module(literals)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class Text:
    """An image with one string at address 0."""

    def __init__(self, data):
        self.data = data

    def read(self, va, size):
        return self.data[va:va + size]


class NodeRuntimeTextLiterals115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-text-literals/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'elsewhere.json', 'literals.py', 'offline.log', 'probe.bin', 'probe.rs', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_against_target(self):
        self.assertEqual(literals.verify(literals.templates.load()), (430, 9190))

    def test_length(self):
        image = Text(b"node_fastnode_slow\0\xff" + bytes(12))
        self.assertEqual(literals.length(image, 0, {9}, [0, 9, 32]), 9)
        self.assertEqual(literals.length(image, 0, {19}, [0, 9, 32]), 9)  # fmt::Arguments
        self.assertEqual(literals.length(image, 9, {9}, [0, 9, 32]), 9)  # a zero byte ends it
        self.assertIsNone(literals.length(image, 0, {8, 18}, [0, 9, 32]))  # no such length in the code
        self.assertIsNone(literals.length(image, 0, {9}, [0, 32]))  # nothing begins there
        self.assertIsNone(literals.length(image, 0, {16}, [0, 32]))  # aligned, but not among the constants of 16 bytes
        self.assertIsNone(literals.length(image, 19, {1}, [19, 20]))  # no text

    def test_length_of_a_merged_constant(self):
        image = Text(b"fast_abci_engine\xff" + bytes(15))
        image.read = lambda va, size: image.data[va - 0x450400:va - 0x450400 + size]
        self.assertIsNone(literals.length(image, 0x450400, {15}, [0x450400, 0x450420]))
        image.data = b"fast_abci_engineconnection_count"
        self.assertEqual(literals.length(image, 0x450400, {16}, [0x450400, 0x450420]), 16)

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-node-runtime-literal-")]
        self.assertEqual((len(mine), sum(r["bytes"] for r in mine)), (386, 8446))
        self.assertTrue(all(r["raw_equal"] and r["component"] == "node-runtime" and r["section"] == ".rodata" for r in mine))


if __name__ == "__main__":
    unittest.main()
