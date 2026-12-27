"""Replay of the RE-008-node115-p02-address-set packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-p02-address-set"


def load():
    spec = importlib.util.spec_from_file_location("p02_address_set_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02AddressSet(unittest.TestCase):
    def test_windows(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (2, 1778, 1714))
        self.assertEqual([(w["start"], w["end"]) for w in doc["windows"]],
                         [(0x1848140, 0x18484B9), (0x2FD0890, 0x2FD0C09)])
        for w in doc["windows"]:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertEqual(w["element_check"]["text"], "0x43ba17")

    def test_asset_wire_set_is_rejected(self):
        mod = load()
        with self.assertRaises(AssertionError):
            mod.element_check(mod.shared.Target(), 0x1847CB0)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-p02-address-set/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'fncmp.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
