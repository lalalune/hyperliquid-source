"""Replay of the RE-008-node115-vendored-p02-decoders packet."""
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-vendored-p02-decoders"


def load():
    spec = importlib.util.spec_from_file_location("vendored_p02_decoders_115", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VendoredP02Decoders(unittest.TestCase):
    def test_windows_and_texts(self):
        doc = load().verify()
        self.assertEqual((doc["windows_total"], doc["bytes_total"]), (362, 325418))
        self.assertEqual(sum(bool(w["texts"]) for w in doc["windows"]), 68)
        names = {"consensus": "struct GossipPriorityGasAuction with 3 elements", "l1-shared": "struct Context with 13 elements"}
        for w in doc["windows"]:
            if w["component"] in names:
                self.assertIn(names[w["component"]], {t for _, t in w["texts"]})

    def test_a_shifted_operand_does_not_name_the_record(self):
        mod = load()
        target = mod.shared.Target()
        doc = mod.json.loads((PACKET / "census.json").read_text())
        for w in doc["windows"]:
            addend = {r["offset"]: r["addend"] for r in w["relocations"]}
            for off, want in w["texts"]:
                at = w["start"] + off - addend[off] + mod.struct.unpack("<i", target.read(w["start"] + off, 4))[0]
                for shift in (-16, 8, 16):
                    self.assertNotEqual(mod.target_pair(target, at + shift), want.encode())

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
