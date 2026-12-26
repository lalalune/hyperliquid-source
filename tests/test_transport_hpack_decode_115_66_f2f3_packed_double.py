"""66h with an F2/F3 prefix on the packed-double opcodes 0F14/15/54/55/56/57 raises #UD.

The six Machine decoders below track 66h as `opsize` and F2/F3 as `repne`/`rep`,
but the packed-double vector dispatch keys on `(two, opsize)` alone, so an
encoding carrying both prefixes executed as the plain 66h form. On hardware the
F2/F3 prefix shadows 66h and the opcode is undefined, raising #UD. The decoders
now refuse the combination; the plain 66h and no-prefix forms keep decoding.
"""
import importlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULES = (
    "transport_hpack_decode_115",
    "transport_hpack_encode_115",
    "transport_lz4_compress_115",
    "transport_peer_json_115",
    "transport_registry_map_115",
    "twap_advance_115",
)

# Encodings that carry both 66h and F2h/F3h; each raises #UD on hardware.
REFUSED = (
    "66f20f15ca",
    "f3660f1508",
    "66f30f54ca",
    "66f20f55ca",
    "66f30f56ca",
    "66f20f57ca",
    "66f30f14ca",
)

# Plain 66h and no-prefix forms, plus the valid 66h+F3 encodings, that must keep
# decoding as before.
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
    ("66f30f6fca", "movx"),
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
