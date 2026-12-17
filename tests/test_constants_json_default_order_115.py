"""Issue #3909. Exercise the captured ELF offline without a Cargo cache."""
from pathlib import Path
import json
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-015-node115-constants-json-default-order"
VERIFY = runpy.run_path(str(PACKET / "verify.py"))


class ConstantsDefaultOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = VERIFY["target"]()
        cls.report = json.loads((PACKET / "records.json").read_bytes())

    def test_scoped_fdes_and_compiler_hashes(self):
        self.assertEqual(self.report["target_sha256"], VERIFY["SHA"])
        self.assertEqual(sum(len(body) for _, body, _, _ in self.frames), 23050)
        for version, count in zip(VERIFY["VERSIONS"], (37, 40)):
            records = self.report[version]
            self.assertEqual(sum(r["match"] for r in records), count)
            for record, (frame, body, sha, plan) in zip(records, self.frames, strict=True):
                self.assertEqual(frame, {k: record[k] for k in frame})
                if frame["start"] in VERIFY["PAIR"]:
                    self.assertIn(VERIFY["PAIR"][frame["start"]], record["symbol"])
                if record["match"]:
                    self.assertEqual(record["source_sha256"], sha)
                    self.assertEqual(record["linked_sha256"], VERIFY["digest"](body))
                    self.assertEqual(record["fields"], len(plan))

    def test_corrupt_default_call_and_sentinel(self):
        def read(pc, size):
            for frame, body, _, _ in self.frames:
                if frame["start"] <= pc < frame["end"]:
                    off = pc - frame["start"]
                    return body[off:off+size]
            self.fail(hex(pc))

        for pc in (0x1775E19, 0x1775E5B, 0x1777A21, 0x1777A30, 0x1777A3B):
            def corrupt(addr, size):
                data = read(addr, size)
                return data[:-1] + bytes([data[-1] ^ 1]) if addr == pc else data

            with self.subTest(pc=hex(pc)), self.assertRaises(ValueError):
                VERIFY["check_order"](corrupt, {0x64E23F8: 0x1773FD0})
        with self.assertRaisesRegex(ValueError, "default target"):
            VERIFY["check_order"](read, {0x64E23F8: 0x1773FD8})

    def test_reject_corrupt_relocation(self):
        plan = {1: (4, -4, 0x1775EE0)}
        for fields in ([], [(1, 4, 0)], [(1, 2, -4)]):
            with self.assertRaises(ValueError):
                VERIFY["link"](0x1775EAC, bytes(5), fields, plan)

    def test_unwind_tail_and_corruption(self):
        rows = self.report["1.0.152"]
        self.assertEqual(sum(r["lsda_bytes"] for r in rows), 556)
        self.assertEqual([r["start"] for r in rows if r["extra_target_nops"]], [0x1778770])
        for r in rows:
            self.assertEqual(r["target_fde_sha256"] == r["linked_fde_sha256"],
                             r["extra_target_nops"] == 0)
        # Reuse an independent compiler record and damage its last CFI byte.
        proof = PACKET.parent / "RE-002-node115-constants-json-locations-link/linked-comparison.json"
        row = json.loads(proof.read_bytes())["records"][0]
        profile = row["unwind"]
        VERIFY["linked_unwind"](row["start"], profile)
        damaged = bytearray.fromhex(profile["source_fde"])
        damaged[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "CFI"):
            VERIFY["linked_unwind"](row["start"], dict(profile, source_fde=damaged.hex()))
