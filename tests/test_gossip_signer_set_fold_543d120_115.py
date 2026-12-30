"""RE-012 #3927: gossip signer-set outer fold, 0x543d120..0x543d2a3 (387 bytes, NO-LSDA)."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-gossip-signer-set-fold-543d120"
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


class GossipSignerSetFold543d120(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {line.split("  ")[1]: line.split("  ")[0] for line in lines}
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file()} - {"MANIFEST.sha256"}
        self.assertEqual(set(listed), present)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-gossip-signer-set-fold-543d120/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness/base/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        for name, digest in listed.items():
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        for name, digest in self.doc["inputs"].items():
            self.assertEqual(sha((PACKET / "harness" / name).read_bytes()), digest, name)

    def test_function_matches_and_changes_are_refused(self):
        records = self.doc["records"]
        self.assertEqual([r["start"] for r in records], [0x543D120])
        r = records[0]
        size = r["end"] - r["start"]
        code = self.bodies[r["source_offset"]:r["source_offset"] + size]
        target = node_bytes(r["start"], r["end"])
        self.assertEqual((size, sha(code), sha(target)), (387, r["source_body_sha256"], r["target_body_sha256"]))
        self.assertEqual(r["lsda_bytes"], 0)
        self.assertIsNone(r["frame"]["lsda"])
        got = byte_progress.compare(code, target, r["relocations"])
        self.assertTrue(got["relocation_qualified"])
        self.assertEqual(got["non_relocation_bytes"], 375)
        self.assertEqual(got["equal_non_relocation_bytes"], 375)
        self.assertEqual(len(r["relocations"]), 3)

        # Negative controls: bit-flip outside relocations and missing relocations
        bad = bytearray(code)
        bad[0] ^= 1
        self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"])
        self.assertFalse(byte_progress.compare(code, target, [])["relocation_qualified"])

    def test_caller_and_unwind_recorded(self):
        r = self.doc["records"][0]
        self.assertEqual([c["call_site"] for c in r["callers"]], ["0x5b2ac16"])
        self.assertEqual(len(bytes.fromhex(r["unwind_instructions"])), 57)
        self.assertIn("packet reproduced", (PACKET / "offline.log").read_text())

    def test_forbid_unsafe_and_zero_llvm_args(self):
        for rel in ("harness/base/src/lib.rs", "harness/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PACKET / rel).read_text())
        self.assertNotIn("llvm-args", self.doc["build"])


if __name__ == "__main__":
    unittest.main()
