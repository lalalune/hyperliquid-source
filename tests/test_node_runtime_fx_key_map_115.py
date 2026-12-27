"""RE-012 #3927: insert, remove and growth of the map with 32-byte keys, against node #115."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-fx-key-map"
SPEC = importlib.util.spec_from_file_location("fx_key_map_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class NodeRuntimeFxKeyMap115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-fx-key-map/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/map/Cargo.toml', 'harness/map/src/lib.rs', 'harness/src/jem_shim.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_match_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc["records"])
        self.assertEqual([(r["start"], r["length"]) for r in records], [(0x4EF8240, 509), (0x4EF8E20, 414), (0x4EFB270, 1450)])
        verify.texts(records, self.target)
        self.assertEqual(verify.controls(blob, records, self.target),
                         {"one_bit_flips_rejected": 2333, "structural_controls_rejected": 14})

    def test_swapped_operands_are_rejected(self):
        body, rows, name = self.bodies["remove"]
        first, second = body[2:12], body[15:25]  # The two movabs of the first product.
        self.assertEqual((first[:2], second[:2]), (b"\x48\xb9", b"\x48\xb8"))
        bad = body[:2] + first[:2] + second[2:] + body[12:15] + second[:2] + first[2:] + body[25:]
        with self.assertRaises(SystemExit):
            verify.analyse(dict(self.bodies, remove=(bad, rows, name)), self.target)


if __name__ == "__main__":
    unittest.main()
