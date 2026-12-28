"""RE-001 #3914: BOLE full access check, 0x451d1c0..0x451d2fe (318 bytes, NO-LSDA)."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-bole-access-451d1c0"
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


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class BoleAccess451d1c0(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)
        for name, digest in self.doc["inputs"].items():
            self.assertEqual(sha((PACKET / "harness" / name).read_bytes()), digest, name)

    def test_function_matches_and_changes_are_refused(self):
        records = self.doc["records"]
        self.assertEqual([r["start"] for r in records], [0x451D1C0])
        r = records[0]
        size = r["end"] - r["start"]
        code = self.bodies[r["source_offset"]:r["source_offset"] + size]
        target = node_bytes(r["start"], r["end"])
        self.assertEqual((size, sha(code), sha(target)), (318, r["source_body_sha256"], r["target_body_sha256"]))
        self.assertEqual(r["lsda_bytes"], 0)
        self.assertIsNone(r["frame"]["lsda"])
        got = byte_progress.compare(code, target, r["relocations"])
        self.assertTrue(got["relocation_qualified"])
        self.assertEqual((got["equal_non_relocation_bytes"], got["non_relocation_bytes"]), (306, 306))
        fields = {x["offset"] + i for x in r["relocations"] for i in range(4)}
        for i in range(size):
            if i in fields:
                continue
            bad = bytearray(code)
            bad[i] ^= 1
            self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], hex(i))
        self.assertFalse(byte_progress.compare(code, target, r["relocations"][1:])["relocation_qualified"])
        frame = r["frame"]["fde"]
        length = struct.unpack("<I", node_bytes(frame, frame + 4))[0]
        self.assertIn(bytes.fromhex(r["unwind_instructions"]), node_bytes(frame, frame + 4 + length))

    def test_every_operand_has_its_target(self):
        r = self.doc["records"][0]
        target = node_bytes(r["start"], r["end"])
        self.assertEqual(len(r["relocations"]), 3)
        for x in r["relocations"]:
            at = x["offset"]
            dest = r["start"] + at - x["addend"] + struct.unpack_from("<i", target, at)[0]
            self.assertEqual(dest, x["target_destination"], hex(at))
            self.assertIn("equal", x["check"])

    def test_forbid_unsafe_and_zero_external_crates(self):
        for rs in (PACKET / "harness").rglob("*.rs"):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(), rs.name)
        lock = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("source =", lock)


if __name__ == "__main__":
    unittest.main()
