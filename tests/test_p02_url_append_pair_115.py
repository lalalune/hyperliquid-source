"""Replay of the RE-011-node115-p02-url-append-pair packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-p02-url-append-pair"


def load():
    spec = importlib.util.spec_from_file_location("p02_url_append_pair_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02UrlAppendPair(unittest.TestCase):
    def test_windows(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"]), (2, 598, 530))
        self.assertEqual([(w["start"], w["end"]) for w in doc["windows"]], [(0x17094B0, 0x17095DB), (0x27400B0, 0x27401DB)])
        for w in doc["windows"]:
            self.assertEqual((w["component"], w["dependency"]), ("evm-rpc", "vendored-crates"))
            self.assertEqual(w["context_check"]["append_encoded"], "0x1770ca0")
        self.assertEqual(doc["windows"][0]["context_check"]["caller_sites"], ["0x17491f6"])

    def test_other_functions_are_rejected(self):
        mod = load()
        t = mod.shared.Target()
        for start in (0x17094B0, 0x27400B0):
            with self.assertRaises(AssertionError):
                mod.context_check(t, start + 0x10)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-p02-url-append-pair/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/build.sh', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
