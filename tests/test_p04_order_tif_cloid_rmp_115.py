"""Offline recheck and corruption controls for RE-002-p04-order-tif-cloid-rmp-fields."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-p04-order-tif-cloid-rmp-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

EXTENTS = [(0x260E230, 346), (0x260F420, 304)]
KEYS = {0x25DB9F9: b"t", 0x25DDE4D: b"tif", 0x25DD29A: b"c", 0x25DDE7B: b"cloid"}


class OrderTifCloidFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("p04_order_fields_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def read(self, vaddr, n):
        """Read n bytes at a virtual address through the PT_LOAD program headers."""
        d = self.node.data
        phoff, = struct.unpack_from("<Q", d, 0x20)
        phentsize, phnum = struct.unpack_from("<HH", d, 0x36)
        for i in range(phnum):
            p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", d, phoff + i * phentsize)
            if p_type == 1 and p_vaddr <= vaddr and vaddr + n <= p_vaddr + p_filesz:
                return d[p_offset + vaddr - p_vaddr:p_offset + vaddr - p_vaddr + n]
        raise ValueError(hex(vaddr))

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-p04-order-tif-cloid-rmp-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents_callers_and_keys(self):
        recs = self.doc["records"]
        self.assertEqual([(r["start"], r["bytes"]) for r in recs], EXTENTS)
        for r in recs:
            _, sites, _, _ = self.census.CALLER[r["start"]]
            for site in sites:
                self.assertEqual(self.node.code(site, site + 1), b"\xe8")
                self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], r["start"])
                key = KEYS[site]
                # the caller passes the key as (rdx = rip-relative pointer, ecx = length) right before the call
                window = self.node.code(site - 24, site)
                self.assertIn(b"\xb9" + struct.pack("<I", len(key)), window)
                lea = window.index(b"\x48\x8d\x15")
                ptr = site - 24 + lea + 7 + struct.unpack("<i", window[lea + 3:lea + 7])[0]
                self.assertEqual(self.read(ptr, len(key)), key)

    def test_callees(self):
        rows = [c for r in self.doc["records"] for c in r["calls"]]
        self.assertEqual([c for c in rows if c["body"] == "different bytes"], [])
        tif = next(r for r in self.doc["records"] if r["start"] == 0x260F420)
        self.assertIn((0x25DA920, "equal outside relocations"), [(c["destination"], c["body"]) for c in tif["calls"]])

    def test_labels_and_components(self):
        delta = self.census.build_delta(self.doc["records"], "x", "y")
        for w in delta["windows"]:
            self.assertEqual(w["component"], "orderbook")
            self.assertEqual((w["dependency"], w["dependency_identity"]), ("vendored-crates", "vendored-crates:rmp-serde"))
            self.assertIn("0x25ddab0", w["label"])

    def test_changed_code_is_rejected(self):
        for r in self.doc["records"]:
            body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
            target = self.node.code(r["start"], r["end"])
            self.assertTrue(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
            covered = {i for x in r["relocations"] for i in range(x["offset"] - 4, x["offset"] + 4)}
            body[next(i for i in range(len(body)) if i not in covered)] ^= 1
            self.assertFalse(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
            with self.assertRaises(ValueError):
                byte_progress.compare(bytes(body[:-1]), target, r["relocations"])


if __name__ == "__main__":
    unittest.main()
