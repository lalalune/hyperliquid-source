"""RE-012 #3927: the format templates of node-runtime in node #115, as data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-format-templates"
spec = importlib.util.spec_from_file_location("format_templates_i3927", PACKET / "templates.py")
templates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(templates)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class NodeRuntimeFormatTemplates115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-format-templates/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe.bin', 'probe.rs', 'records.json', 'target.json', 'templates.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_against_target(self):
        self.assertEqual(templates.verify(templates.load()), (166, 6986))

    def test_pieces(self):
        self.assertEqual(templates.decode(b"\xc0\x02: \xc0\0rest"), ([None, ": ", None], 6))
        self.assertEqual(templates.decode(b"\x80\x03\0a{b\xc0\0"), (["a{b", None], 8))
        self.assertEqual(templates.source_text(["a{b", None, "\n"]), '"a{{b{}\\n"')
        for bad in (b"\xc1\0\0\0\0\0", b"\x05ab"):
            with self.assertRaises((ValueError, IndexError)):
                templates.decode(bad)

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-node-runtime-template-")]
        # 166 templates, 6,986 B. The packet of the crate builds registers 10 of them.
        self.assertEqual((len(mine), sum(r["bytes"] for r in mine)), (156, 6684))
        self.assertTrue(all(r["raw_equal"] and r["component"] == "node-runtime" and r["section"] == ".rodata" for r in mine))


if __name__ == "__main__":
    unittest.main()
