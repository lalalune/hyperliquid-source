"""Field matcher of the node #115 `Exchange` state record: replay, owner and corruption checks."""
import hashlib
import importlib.util
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-exchange-field-visitors"
READERS = {0x1850600: (0x2ba84b0, 0x2baaea0), 0x2fd7260: (0x3bd7d50, 0x3bdb2b0), 0x4827e70: (0x5474e00, 0x54777f0),
           0x1d7f620: (0x2baba10,), 0x3efb050: (0x3bda740,)}

PARENTS = {0x1850600: 0x199ce60, 0x2fd7260: 0x32caf70, 0x4827e70: 0x49da420, 0x1d7f620: 0x1f2bd40, 0x3efb050: 0x40908e0}


class ExchangeFieldVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("exchange_match_115", PACKET / "match.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.census = mod.census
        cls.census.HERE = PACKET
        cls.doc = cls.census.verify()          # bytes, extents, digests and one flipped byte per window
        cls.target = cls.census.Target()

    def test_windows(self):
        self.assertEqual(sorted(w["start"] for w in self.doc["windows"]), sorted(a for v in READERS.values() for a in v))
        self.assertEqual(self.doc["bytes_total"], 46767)

    def test_manifest(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
            entries.append(rel)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'match.py', 'offline.log', 'plan.json'],
        )
        self.assertEqual(len(entries), 12)

    def refs(self, start):
        """(call targets, &str constants) of one target function."""
        t = self.target
        code, data, calls, texts = t.read(start, t.fde[start] - start), t.sec[".data.rel.ro"], set(), set()
        for m in re.finditer(rb"\xe8(?=(....))", code, re.S):
            calls.add(start + m.end() + 4 + struct.unpack("<i", m[1])[0])
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(....))", code, re.S):
            at = start + m.end() + 4 + struct.unpack("<i", m[1])[0]
            if data[0] <= at < data[0] + data[2] and at in t.rel:
                texts.add(t.read(t.rel[at], min(64, struct.unpack("<Q", t.read(at + 8, 8))[0])))
        return calls, texts

    def test_readers_decode_struct_exchange(self):
        for reader, visitors in READERS.items():
            self.assertLessEqual(set(visitors), self.refs(reader)[0], hex(reader))
            calls, texts = self.refs(PARENTS[reader])
            self.assertIn(reader, calls)
            for c in calls & set(self.target.fde):
                texts |= self.refs(c)[1]
            self.assertIn(b"struct Exchange with 59 elements", texts, hex(reader))

    def test_source_has_the_target_names(self):
        source = (PACKET / "harness/l/src/lib.rs").read_text()
        self.assertEqual(len(re.findall(r"pub \w+: Opaque", source)), 59)
        for name in ("default_perp_dex_limits", "hip3_isolated_only"):
            self.assertIn(name, source)


if __name__ == "__main__":
    unittest.main()
