"""Check the RE-001-i3912-collect-result-vec-option-drop body against node #115 without a build."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3912-collect-result-vec-option-drop"
SHARD = ROOT / "research/byte-windows/foundation-i3912-collect-result-drop.json"
ELF = ROOT / "artifacts/node/115/hl-node"


def text_bytes(va, n):
    import subprocess
    for line in subprocess.check_output(["readelf", "-lW", str(ELF)], text=True).splitlines():
        p = line.split()
        if p and p[0] == "LOAD":
            off, v, fs = int(p[1], 16), int(p[2], 16), int(p[4], 16)
            if v <= va and va + n <= v + fs:
                with open(ELF, "rb") as f:
                    f.seek(off + va - v)
                    return f.read(n)
    raise AssertionError("unmapped")


class TestCollectResultVecOptionDrop(unittest.TestCase):
    def test_manifest(self):
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_body_equal_outside_relocations(self):
        rec = json.loads((PKT / "records.json").read_text())["records"]
        self.assertEqual(len(rec), 1)
        r = rec[0]
        self.assertEqual((r["start"], r["end"]), (0x37BDA40, 0x37BDB8F))
        body = (PKT / "bodies.bin").read_bytes()[r["source_offset"]:r["source_offset"] + 335]
        self.assertEqual(hashlib.sha256(body).hexdigest(), r["source_body_sha256"])
        target = text_bytes(0x37BDA40, 335)
        self.assertEqual(hashlib.sha256(target).hexdigest(), r["target_body_sha256"])
        mask = {x["offset"] + i for x in r["relocations"] for i in range(4)}
        self.assertEqual(len(r["relocations"]), 8)
        self.assertEqual([i for i in range(335) if body[i] != target[i] and i not in mask], [])
        self.assertEqual(sum(body[i] == target[i] for i in range(335)), 305)
        flipped = bytearray(body)
        flipped[0] ^= 1
        self.assertNotEqual(bytes(flipped)[0], target[0])

    def test_shard(self):
        ws = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"], w["dependency"]) for w in ws],
                         [(0x37BDA40, 0x37BDB8F, "foundation", "vendored-crates")])


if __name__ == "__main__":
    unittest.main()
