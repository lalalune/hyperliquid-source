"""Replay and controls for RE-002-i11389-alloy-header-owned-writer (alloy Header and Withdrawal writers)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-alloy-header-owned-writer"
sys.path.insert(0, str(ROOT / "tools"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AlloyHeaderOwnedWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = load("alloy_header_owned_115", PACKET / "census.py")
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_replay(self):
        t = self.p.c.verify(self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["shapes"]), (4, 5570, 5024, 3))
        self.assertEqual(sorted(r["start"] for r in self.doc["records"]), [0x22a2650, 0x22da880, 0x22db3b0, 0x5adfd60])
        want = {0x22a2650: (756, "alloy_eips", "all5", "eip4895..Withdrawal"),
                0x22da880: (1661, "alloy_consensus", "all4", "block..header..Header"),
                0x22db3b0: (1492, "alloy_consensus", "all3", "block..header..Header"),
                0x5adfd60: (1661, "alloy_consensus", "all4", "block..header..Header")}
        for r in self.doc["records"]:
            size, crate, build, name = want[r["start"]]
            self.assertEqual((r["end"] - r["start"], r["crate"], r["build"]), (size, crate, build))
            self.assertIn(name, r["symbol"])

    def test_flipped_byte_fails(self):
        r = self.doc["records"][0]
        masked = {f["offset"] + i for f in r["relocations"] for i in range(4)}
        at = next(i for i in range(200, 1661) if i not in masked)
        blob = bytearray(self.blob)
        blob[r["source_offset"] + at] ^= 1
        with self.assertRaises(ValueError):
            self.p.c.verify(self.doc, bytes(blob))

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        rows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"].startswith(self.p.c.PREFIX)}
        want = {w["id"]: w for w in self.p.windows(self.doc)}
        self.assertEqual(sorted(rows), sorted(want))
        for k, w in want.items():
            row = {a: b for a, b in rows[k].items() if a != "prior_candidate"}
            self.assertEqual(row, w)
            self.assertEqual((row["component"], row["dependency"]), ("foundation", "vendored-crates"))

    def test_callers_are_registered_windows(self):
        import byte_progress
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
        for site, dest, host_id in ((0x225fcbb, 0x22da880, "node115-deps-wave-alloy-serde-225fa60"),
                                      (0x5274b5b, 0x5adfd60, "node115-deps-wave-alloy-serde-5274900"),
                                      (0x25af33f, 0x22db3b0, "node115-p11-json-25af190"),
                                      (0x25284bf, 0x22a2650, "node115-rmp-json-w13-2528350")):
            off = site - 0x1419300 + 0x1418300
            self.assertEqual(data[off], 0xE8)
            self.assertEqual(site + 5 + int.from_bytes(data[off + 1:off + 5], "little", signed=True), dest)
            host = [w for w in reg if w["start"] <= site < w["end"]]
            self.assertEqual(len(host), 1)
            self.assertEqual(host[0]["id"], host_id)


if __name__ == "__main__":
    unittest.main()
