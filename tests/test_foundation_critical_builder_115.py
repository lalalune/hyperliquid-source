"""Regression and corruption checks for the #115 critical initializer."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-message-init/critical"
SHARD = ROOT / "research/byte-windows/foundation-critical-builder.json"


def flipped(data, position):
    altered = bytearray(data)
    altered[position] ^= 1
    return altered


class CriticalBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.linked = bytes.fromhex(cls.record["target_hex"])
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.masks = cls.record["relocations"]

    def test_pins_and_registration(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-message-init/critical/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'driver.rs', 'negative.log', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest)
        window, = json.loads(SHARD.read_bytes())["windows"]
        window = window.get("prior_candidate") or window
        self.assertEqual(window["component"], "foundation")
        self.assertEqual(window["target"], "node115")
        self.assertEqual((window["start"], window["end"]), (0x150C020, 0x150C1DE))
        self.assertEqual(window["source"]["body_sha256"], self.v["digest"](self.code))
        self.assertEqual(window["target_body_sha256"], self.v["digest"](self.linked))
        self.assertEqual(window["relocations"]["pointer"], ["relocations"])
        self.assertEqual(self.record["target_sha256"], self.v["SHA256"])

    def test_full_body_and_every_redirect(self):
        compare = self.v["compare"]
        check = self.v["check_edges"]
        self.assertEqual(compare(self.code, self.linked, self.masks), self.record["comparison"])
        check(self.linked, self.masks)
        fields = {m["offset"] + i for m in self.masks for i in range(4)}
        self.assertEqual(len(fields), 60)
        for i in range(446):
            bad = flipped(self.linked, i)
            self.assertEqual(compare(self.code, bad, self.masks)["relocation_qualified"], i in fields)
            if i in fields:
                with self.assertRaisesRegex(ValueError, "destination"):
                    check(bad, self.masks)
        wrong = bytearray(self.linked)
        for offset, target in [(401, 0x150C3C0), (409, 0x150C320)]:
            struct.pack_into("<i", wrong, offset, target - 0x150C020 - offset - 4)
        with self.assertRaisesRegex(ValueError, "destination 401"):
            check(wrong, self.masks)
        masks = [dict(m) for m in self.masks]
        masks[7]["addend"] = -4
        with self.assertRaisesRegex(ValueError, "relocation 299"):
            check(self.linked, masks)

    def test_label_empty_table_and_unwind(self):
        check = self.v["check_data"]
        table = bytes.fromhex(self.record["unwind"]["bytes"])
        self.assertEqual(len(self.record["unwind"]["regions"]), 6)
        data = [b"N/A (non-production)", bytes(32), b"\xff" * 16, table]
        check(*data, table)
        for idx, block in enumerate(data):
            for i in range(len(block)):
                bad = data.copy()
                bad[idx] = flipped(block, i)
                with self.assertRaises(ValueError):
                    check(*bad, table)


if __name__ == "__main__":
    unittest.main()
