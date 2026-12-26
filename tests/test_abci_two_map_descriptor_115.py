"""Two-map Visit descriptor in the ABCI state-root parent."""
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-two-map-descriptor"
SHARD = "research/data-windows/abci-two-map-descriptor.json"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import descriptor as desc
from byte_progress import compare_data


class TwoMapDescriptor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (PACKET / "descriptor.bin").read_bytes()
        cls.saved = json.loads((PACKET / "descriptor.json").read_bytes())
        cls.inputs = desc.target_inputs()

    def test_registered_object(self):
        index = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(SHARD), 1)
        row, = json.loads((ROOT / SHARD).read_bytes())["data_windows"]
        self.assertEqual((row["address"], row["size"], row["component"]), (desc.VA, 40, "abci"))
        self.assertEqual(self.saved, desc.record(self.raw, self.saved["symbols"]))
        target, refs, _ = self.inputs
        dyn = {desc.VA + offset: (kind, value) for offset, kind, value in refs}
        result = compare_data(self.raw, target, self.saved["relocations"], dyn, desc.VA)
        self.assertTrue(result["raw_equal"])
        self.assertEqual(row["source"]["body_sha256"], desc.sha(self.raw))

    def test_each_byte_and_reference_matters(self):
        target, refs, context = self.inputs
        for i in range(len(self.raw)):
            changed = bytearray(self.raw)
            changed[i] ^= 1
            with self.assertRaisesRegex(ValueError, "descriptor bytes"):
                desc.compare(changed, target, refs, context)
        for i, (off, kind, addr) in enumerate(refs):
            for change in [(off + 1, kind, addr), (off, kind - 1, addr), (off, kind, addr + 1)]:
                with self.assertRaisesRegex(ValueError, "slot bindings"):
                    desc.compare(self.raw, target, refs[:i] + [change] + refs[i+1:], context)
        with self.assertRaisesRegex(ValueError, "parent reference"):
            desc.compare(self.raw, target, refs, context[:-1] + bytes([context[-1] ^ 1]))

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64" and
                         shutil.which("rustc") and subprocess.run(
                             ["rustc", "+1.95.0", "--version"], capture_output=True).returncode == 0,
                         "requires Linux x86-64 rustc 1.95.0")
    def test_two_clean_builds(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "descriptor.py")], cwd=ROOT, check=True)
