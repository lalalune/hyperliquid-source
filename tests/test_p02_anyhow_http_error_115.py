"""Replay of the RE-008-node115-p02-anyhow-http-error packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-p02-anyhow-http-error"


def load():
    spec = importlib.util.spec_from_file_location("p02_anyhow_http_error_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02AnyhowHttpError(unittest.TestCase):
    def test_windows(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (1, 160, 137))
        w = doc["windows"][0]
        self.assertEqual((w["start"], w["end"]), (0x16d4860, 0x16d4900))
        self.assertEqual((w["component"], w["dependency"]), ("evm-rpc", "vendored-crates"))
        self.assertEqual(w["vtable_check"]["debug_display"], ["0x2e50480", "0x2e505e0"])

    def test_other_construct_is_rejected(self):
        mod = load()
        with self.assertRaises(AssertionError):
            mod.vtable_check(mod.shared.Target(), 0x14cbfc0)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-p02-anyhow-http-error/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'fncmp.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
