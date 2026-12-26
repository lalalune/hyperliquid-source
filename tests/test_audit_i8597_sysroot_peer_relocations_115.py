"""Independent verification and corruption controls for RE-002-i3929-sysroot-peer-relocations."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-sysroot-peer-relocations"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from verify_packets import parse_manifest  # noqa: E402


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


class SysrootPeerRelocations115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.report = json.loads((PACKET / "comparison.json").read_text())
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()
        cls.secs = {s["name"]: s for s in sections(cls.node)}
        cls.shift = cls.secs[".text"]["offset"] - cls.secs[".text"]["address"]
        cls.frames = {f["start"]: f["end"] for f in fde_extents(cls.node)[1] if f["section"] == ".text"}

    def test_manifest_and_digests(self):
        self.assertEqual(digest(self.node), TARGET_SHA256)
        self.assertEqual(self.report["target_sha256"], TARGET_SHA256)
        self.assertEqual(digest(self.placed), self.report["placed_sha256"])
        self.assertEqual(digest(self.rejected), self.report["rejected_sha256"])
        entries = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertEqual({rel for _, rel in entries}, {'README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'})
        for expected, rel in entries:
            self.assertEqual(digest((PACKET / rel).read_bytes()), expected, rel)

    def test_independent_reconstruction_and_negative_controls(self):
        # Load pinned source census/packet bodies (binary and hex) and relocations
        source_by_start = {}
        for rel, expected_sha in self.report["sources"].items():
            raw = (ROOT / rel).read_bytes()
            self.assertEqual(digest(raw), expected_sha, rel)
            if not rel.endswith(".json") or rel.endswith("comparison.json"):
                continue
            doc = json.loads(raw)
            parent = (ROOT / rel).parent
            if (parent / "bodies.bin").is_file():
                blob = (parent / "bodies.bin").read_bytes()
            else:
                blob = bytes.fromhex((parent / "rebuilt.hex").read_text(encoding="ascii"))
            for row in doc.get("records", doc.get("windows", [])):
                a, b = row["start"], row["end"]
                if a in source_by_start:
                    continue
                off = row.get("source_offset", row.get("source_body_offset", 0))
                source_by_start[a] = (row, blob[off:off + (b - a)])

        witness_starts = {w[0] for w in self.report["witnesses"]}
        records = self.report["records"]
        unchanged = self.report["unchanged"]
        self.assertEqual(len(records), 469)
        self.assertEqual(len(unchanged), 18)
        self.assertEqual(len(records) + len(unchanged), self.report["stats"]["attempted"])

        # Verify every witness listed in comparison.json matches node #115 target digest
        for a, _fde, target_sha, _refs in self.report["witnesses"]:
            b = self.frames[a]
            target = self.node[a + self.shift:b + self.shift]
            self.assertEqual(digest(target), target_sha)

        full_count = 0
        full_bytes = 0
        placed_fields = 0
        remaining_fields = 0
        gain_total = 0
        by_kind = Counter()
        for r in records:
            a, b = r["start"], r["end"]
            self.assertNotIn(a, witness_starts)
            self.assertIn(r["peer"], witness_starts)
            self.assertEqual(self.frames[a], b)
            self.assertEqual(r["sha256"], r["source_body_sha256"])

            src_row, unlinked = source_by_start[a]
            self.assertEqual(digest(unlinked), r["unlinked_sha256"])
            piece = self.placed[r["source_offset"]:r["source_offset"] + (b - a)]
            self.assertEqual(digest(piece), r["source_body_sha256"])
            target = self.node[a + self.shift:b + self.shift]
            self.assertEqual(digest(target), r["target_body_sha256"])

            orig_rels = [
                dict(offset=f["offset"], width=4, kind=f.get("kind", f.get("type")), addend=f["addend"])
                for f in src_row["relocations"]
            ]
            self.assertEqual(len(orig_rels), len(r["destinations"]))
            rem_offsets = {f["offset"] for f in r["relocations"]}
            rebuilt = bytearray(unlinked)
            placed_offsets = []
            for f, dest in zip(orig_rels, r["destinations"], strict=True):
                pos = f["offset"]
                self.assertEqual(unlinked[pos:pos + 4], bytes(4))
                if pos in rem_offsets:
                    self.assertEqual(piece[pos:pos + 4], bytes(4))
                    remaining_fields += 1
                    continue
                struct.pack_into("<i", rebuilt, pos, dest + f["addend"] - (a + pos))
                self.assertEqual(rebuilt[pos:pos + 4], target[pos:pos + 4])
                # Negative control: +8 byte destination shift must fail
                shifted = struct.pack("<i", dest + 8 + f["addend"] - (a + pos))
                self.assertNotEqual(shifted, target[pos:pos + 4])
                placed_offsets.append(pos)
                placed_fields += 1
                by_kind[f["kind"]] += 1

            self.assertEqual(bytes(rebuilt), piece)
            self.assertTrue(placed_offsets)
            res = compare(piece, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual(res["raw_equal"], not r["relocations"])
            self.assertEqual(res["raw_equal_bytes"], r["raw_equal_bytes"])
            gain_total += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]
            if not r["relocations"]:
                full_count += 1
                full_bytes += b - a
                self.assertEqual(piece, target)

            # Corruption control: flipping 1 bit in a placed field must fail compare
            damaged = bytearray(piece)
            damaged[placed_offsets[0]] ^= 1
            self.assertFalse(compare(bytes(damaged), target, r["relocations"])["relocation_qualified"])

        self.assertEqual(full_count, 144)
        self.assertEqual(full_bytes, 87290)
        self.assertEqual(placed_fields, 3603)
        unchanged_rem = sum(len(u["relocations"]) for u in unchanged)
        self.assertEqual(remaining_fields + unchanged_rem, self.report["stats"]["remaining_fields"])
        self.assertEqual(self.report["stats"]["remaining_fields"], 971)
        self.assertEqual(gain_total, 13582)
        self.assertEqual(by_kind, {2: 541, 4: 663, 9: 2399})


if __name__ == "__main__":
    unittest.main()
