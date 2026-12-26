"""66h with an F2/F3 prefix on the packed-double opcodes 0F14/15/54/55/56/57 raises #UD."""
import importlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULES = (
    "staking_listed_set115",
    "staking_membership_request115",
    "staking_snapshot_members115",
    "staking_validator_nested_key115",
    "staking_validator_reference115",
    "staking_validator_snapshot115",
)

REFUSED = ("66f20f15ca", "f3660f1508", "66f30f54ca", "66f20f55ca", "66f30f56ca", "66f20f57ca", "66f30f14ca")

CONTROLS = (
    ("660f15ca", "unpckhpd"),
    ("0f15ca", "unpckhps"),
    ("660f54ca", "andpd"),
    ("0f54ca", "andps"),
    ("660f56ca", "orpd"),
    ("0f56ca", "orps"),
    ("660f57ca", "xorps"),
    ("0f57ca", "xorps"),
    ("66f30f58ca", "addss"),
)

VA = 0x1000


def loader(raw):
    data = bytes.fromhex(raw)
    return lambda at, n: data[at - VA:at - VA + n]


class PackedDoublePrefixShadowTests(unittest.TestCase):
    def test_66h_with_f2_or_f3_is_refused(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for raw in REFUSED:
                with self.subTest(module=name, raw=raw):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode(loader(raw), VA)

    def test_plain_and_valid_forms_still_decode(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for raw, op in CONTROLS:
                with self.subTest(module=name, raw=raw):
                    self.assertEqual(mod.decode(loader(raw), VA).op, op)


if __name__ == "__main__":
    unittest.main()
