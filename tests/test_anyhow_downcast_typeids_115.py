"""anyhow object_downcast FDE twins carry the E that their TypeId constant names (Refs 11389)."""
import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-anyhow-downcast-typeids"


class AnyhowDowncastTypeIds115Test(unittest.TestCase):
    def test_labels_agree_with_typeids(self):
        done = subprocess.run([sys.executable, str(PACKET / "relabel.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertIn("34 twins, 19 E named from typeids.txt, 15 not identified", done.stdout)
        self.assertIn("all shard labels agree with the TypeId reading", done.stdout)
        self.assertIn("canonical 0x14cba20 compares 2e6aeecefc4513bb1dec1078a58555b5 = alloc::string::String", done.stdout)
        self.assertEqual(done.stdout, "".join((PACKET / "offline.log").read_text().splitlines(True)[1:]))

    def test_a_name_from_another_error_vtable_is_rejected(self):
        spec = importlib.util.spec_from_file_location("anyhow_downcast_relabel", PACKET / "relabel.py")
        packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packet)
        read, rows = packet.vtable_labels, json.loads((packet.TYPES / "types.json").read_text())
        self.assertEqual(len(read(packet.image())), 3)
        rows[0]["dyn_error_methods"], rows[2]["dyn_error_methods"] = rows[2]["dyn_error_methods"], rows[0]["dyn_error_methods"]
        packet.vtable_labels = lambda rd: read(rd, rows)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(AssertionError, "node115-fde-twin-16d45"):
            packet.main(False)


if __name__ == "__main__":
    unittest.main()
