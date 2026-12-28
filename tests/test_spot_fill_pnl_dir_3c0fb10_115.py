"""RE-004 #3908: Spot fill closed-PnL & direction helper, 0x3c0fb10..0x3c0fe7c (876 bytes, NO-LSDA)."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-spot-fill-pnl-dir-3c0fb10"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

sha = lambda b: hashlib.sha256(b).hexdigest()


def node_bytes(start, end):
    """Bytes of the target's loaded image."""
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        head = f.read(64)
        at, step, count = struct.unpack_from("<Q", head, 32)[0], *struct.unpack_from("<HH", head, 54)
        f.seek(at)
        table = f.read(step * count)
        for i in range(count):
            kind, _, offset, va, _, size = struct.unpack_from("<IIQQQQ", table, i * step)
            if kind == 1 and va <= start and end <= va + size:
                f.seek(offset + start - va)
                return f.read(end - start)
    raise ValueError(hex(start))


class SpotFillPnlDir3c0fb10(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {line.split("  ")[1]: line.split("  ")[0] for line in lines}
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file()} - {"MANIFEST.sha256"}
        self.assertEqual(set(listed), present)
        for name, digest in listed.items():
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        for name, digest in self.doc["inputs"].items():
            self.assertEqual(sha((PACKET / "harness" / name).read_bytes()), digest, name)

    def test_function_matches_and_changes_are_refused(self):
        records = self.doc["records"]
        self.assertEqual([r["start"] for r in records], [0x3C0FB10])
        r = records[0]
        size = r["end"] - r["start"]
        code = self.bodies[r["source_offset"]:r["source_offset"] + size]
        target = node_bytes(r["start"], r["end"])
        self.assertEqual((size, sha(code), sha(target)), (876, r["source_body_sha256"], r["target_body_sha256"]))
        self.assertEqual(r["lsda_bytes"], 0)
        self.assertIsNone(r["frame"]["lsda"])
        got = byte_progress.compare(code, target, r["relocations"])
        self.assertTrue(got["relocation_qualified"])
        self.assertEqual(got["non_relocation_bytes"], 788)
        self.assertEqual(got["equal_non_relocation_bytes"], 788)
        self.assertEqual(len(r["relocations"]), 22)

        # Negative controls: bit-flip outside relocations and missing relocations
        bad = bytearray(code)
        bad[0] ^= 1
        self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"])
        self.assertFalse(byte_progress.compare(code, target, [])["relocation_qualified"])

    def test_caller_and_unwind_recorded(self):
        r = self.doc["records"][0]
        self.assertEqual([c["call_site"] for c in r["callers"]], ["0x545ef0f"])
        self.assertEqual([c["got_slot"] for c in r["callers"]], ["0x64e9618"])
        self.assertEqual(len(bytes.fromhex(r["unwind_instructions"])), 59)
        self.assertIn("packet reproduced", (PACKET / "offline.log").read_text())

    def test_forbid_unsafe_and_zero_llvm_args(self):
        for fn in ("ext.rs", "leg.rs", "map_wrap.rs", "qtys.rs", "spot_meta.rs", "main.rs"):
            src = (PACKET / "harness/src" / fn).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src, fn)
        self.assertNotIn("llvm-args", self.doc["build"])


if __name__ == "__main__":
    unittest.main()
