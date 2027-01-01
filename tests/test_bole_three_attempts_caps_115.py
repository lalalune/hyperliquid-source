"""RE-001 #3914: three attempts of a lending change with caps, 0x2bb68e0 and 0x5490660."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-bole-three-attempts-with-caps"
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


class BoleThreeAttempts(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {line.split("  ")[1]: line.split("  ")[0] for line in lines}
        present = {p.relative_to(PACKET).as_posix() for p in sorted(PACKET.rglob("*")) if p.is_file()} - {"MANIFEST.sha256"}
        self.assertEqual(set(listed), present)
        for name, digest in listed.items():
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        for name, digest in self.doc["inputs"].items():
            self.assertEqual(sha((PACKET / "harness" / name).read_bytes()), digest, name)

    def test_both_functions_match_and_changes_are_refused(self):
        records = self.doc["records"]
        self.assertEqual([r["start"] for r in records], [0x2BB68E0, 0x5490660])
        for r, want, plain, frame in zip(records, (2435, 2862), (2327, 2718), (0x1187C2C, 0x13532A4)):
            size = r["end"] - r["start"]
            code = self.bodies[r["source_offset"]:r["source_offset"] + size]
            target = node_bytes(r["start"], r["end"])
            self.assertEqual((size, sha(code), sha(target)), (want, r["source_body_sha256"], r["target_body_sha256"]))
            got = byte_progress.compare(code, target, r["relocations"])
            self.assertTrue(got["relocation_qualified"])
            self.assertEqual((got["equal_non_relocation_bytes"], got["non_relocation_bytes"]), (plain, plain))
            fields = {x["offset"] + i for x in r["relocations"] for i in range(4)}
            for i in range(0, size, 41):
                if i in fields:
                    continue
                bad = bytearray(code)
                bad[i] ^= 1
                self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], hex(i))
            self.assertFalse(byte_progress.compare(code, target, r["relocations"][1:])["relocation_qualified"])
            length = struct.unpack("<I", node_bytes(frame, frame + 4))[0]
            self.assertIn(bytes.fromhex(r["unwind_instructions"]), node_bytes(frame, frame + 4 + length))

    def test_every_operand_has_its_target(self):
        for r in self.doc["records"]:
            target = node_bytes(r["start"], r["end"])
            for x in r["relocations"]:
                at = x["offset"]
                dest = r["start"] + at - x["addend"] + struct.unpack_from("<i", target, at)[0]
                self.assertEqual(dest, x["target_destination"], hex(at))
                self.assertNotIn("not compared", x["check"].replace("external callee, not compared", ""))

    def test_registry_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/five-l1-bole-pair-1225.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        for r in self.doc["records"]:
            w = rows[r["start"]]
            while w.get("prior_candidate") and "RE-001-node115-bole-three-attempts-with-caps/" not in w["source"]["path"]:
                w = w["prior_candidate"]
            self.assertEqual((w["end"], w["source"]["offset"], w["source"]["body_sha256"]), (r["end"], r["source_offset"], r["source_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
