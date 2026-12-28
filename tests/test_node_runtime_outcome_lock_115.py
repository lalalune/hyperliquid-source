"""RE-012 #3927 outcome metadata cache lock, Linux x86-64 node #115."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-outcome-lock-placement"


class OutcomeLock115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = runpy.run_path(str(PACKET/"verify.py"))
        cls.image = cls.verifier["uc"].load_target()
        cls.record = json.loads((PACKET/"compiler.json").read_bytes())

    def test_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-outcome-lock-placement/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiler.json', 'helper.log', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        for line in (PACKET/"MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET/name).read_bytes()).hexdigest(), expected, name)
        code, result = self.verifier["compare"](self.image, self.record)
        self.assertEqual(code, (PACKET/"placed.bin").read_bytes())
        self.assertEqual(result, json.loads((PACKET/"records.json").read_bytes()))
        self.assertEqual(result["placed_sha256"], "295105e21d8c14130124d2d3a7a7753558c65c550cfcb65b1aa2352dd8470109")
        self.assertEqual(len(result["fields"]), 29)
        self.assertEqual([r["call"] for r in result["callers"]], [0x2AEDBF1, 0x2CB91DB])

    def test_wrong_object(self):
        for idx, key, value in [(0, "addend", 0), (1, "symbol", "memcpy"), (2, "kind", 4),
                                (24, "symbol", "value_drop"), (24, "offset", 0x512)]:
            bad = deepcopy(self.record)
            bad["fields"][idx][key] = value
            with self.subTest(index=idx, key=key), self.assertRaises(ValueError):
                self.verifier["place"](self.image, bad)
        for i in (0, 0x511, 1342):
            bad = deepcopy(self.record)
            body = bytearray.fromhex(bad["body"])
            body[i] ^= 1
            bad["body"] = body.hex()
            with self.assertRaises(ValueError):
                self.verifier["compare"](self.image, bad)

    def test_wrong_cleanup(self):
        bad = deepcopy(self.record)
        bad["unwind"]["lsda"] = ""
        with self.assertRaisesRegex(ValueError, "unwind"):
            self.verifier["compare"](self.image, bad)
        with patch.dict(self.image.slots, {0x64E5F88: self.image.slots[0x64E5C00]}):
            with self.assertRaisesRegex(ValueError, "Arc slot"):
                self.verifier["compare"](self.image, self.record)
