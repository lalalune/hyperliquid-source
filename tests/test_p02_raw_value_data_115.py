"""Replay of the RE-011-node115-p02-raw-value-data packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-p02-raw-value-data"


def load():
    spec = importlib.util.spec_from_file_location("p02_raw_value_data_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02RawValueData(unittest.TestCase):
    def test_windows(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (1, 269, 239))
        w = doc["windows"][0]
        self.assertEqual((w["start"], w["end"]), (0x173EA10, 0x173EB1D))
        self.assertEqual((w["component"], w["dependency"]), ("evm-rpc", "vendored-crates"))
        self.assertEqual(w["context_check"], {"value_serializer": "0x173edc0", "caller_site": "0x17023e6", "caller": "0x17023b0"})

    def test_other_functions_are_rejected(self):
        mod = load()
        for start in (0x17024E0, 0x1707010):
            with self.assertRaises(AssertionError):
                mod.context_check(mod.shared.Target(), start)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-p02-raw-value-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'fncmp.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
