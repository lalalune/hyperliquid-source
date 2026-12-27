"""Gas auction change writers of node #115: replay, digests and the facts the type rests on."""
import hashlib
import importlib.util
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-gas-auction-change"
CHANGE = {0x28e7230: 0x28de9d0, 0x28e7340: 0x28dde70, 0x53afd90: 0x53a8470, 0x53afea0: 0x53a7cd0}
OPTION = (0x25bdfd0, 0x466fd10, 0x50a3140)


class GasAuctionChange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("gas_auction_match_115", PACKET / "match.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.census = mod.census
        cls.census.HERE = PACKET
        cls.doc = cls.census.verify()          # bytes, extents, digests and one flipped byte per window
        cls.t = cls.census.Target()

    def test_windows(self):
        self.assertEqual(sorted(w["start"] for w in self.doc["windows"]), sorted([*CHANGE, *OPTION]))
        self.assertEqual(self.doc["bytes_total"], 1821)
        self.assertEqual(self.doc["raw_equal_bytes"], 1548)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-gas-auction-change/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'match.py', 'offline.log', 'plan.json', 'replay.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def calls(self, start):
        code = self.t.read(start, self.t.fde[start] - start)
        return [start + m.end() + 4 + struct.unpack("<i", m[1])[0] for m in re.finditer(rb"\xe8(?=(....))", code, re.S)]

    def rodata(self, start, size):
        """Bytes at every rip-relative lea of one function."""
        code, out = self.t.read(start, self.t.fde[start] - start), []
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(....))", code, re.S):
            out.append(self.t.read(start + m.end() + 4 + struct.unpack("<i", m[1])[0], size))
        return out

    def test_each_copy_calls_its_parameter_writer(self):
        for change, params in CHANGE.items():
            self.assertIn(params, self.calls(change))
            self.assertIn(b"GasAuctionChange", self.rodata(change, 16))
            self.assertIn(b"GasAuctionChangeParams", self.rodata(params, 22))

    def test_optional_nonzero_writer(self):
        self.assertEqual(self.calls(0x53a7cd0).count(0x50a3140), 2)    # fields d and i
        for caller in (0x50b27e0, 0x50b2aa0):                           # vote variant N { s, j }
            self.assertIn(0x50a3140, self.calls(caller))
        self.assertIn(bytes.fromhex("4885f6"), self.t.read(0x50a3140, 16))   # test rsi, rsi: None is zero

    def test_source_has_the_target_shape(self):
        source = (PACKET / "harness/l/src/lib.rs").read_text()
        self.assertRegex(source, r"enum GasAuctionChange \{\s+D,\s+E\(GasAuctionChangeParams\),")
        self.assertEqual(source.count("Option<Unvalidated<NonZeroU64>>"), 4)


if __name__ == "__main__":
    unittest.main()
