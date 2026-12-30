"""RE-001 #3914: the largest amount of a lending change, 0x2bba100 and 0x548f430."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-bole-max-amount"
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


class BoleMaxAmount(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-bole-max-amount/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/cons/Cargo.toml', 'harness/cons/src/company.rs', 'harness/cons/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/bole/health.rs', 'harness/l1/src/bole/mod.rs', 'harness/l1/src/bole/reserve.rs', 'harness/l1/src/bole/user_state.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/meta.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'offline.log', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {line.split("  ")[1]: line.split("  ")[0] for line in lines}
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file()} - {"MANIFEST.sha256"}
        self.assertEqual(set(listed), present)
        for name, digest in listed.items():
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        for name, digest in self.doc["inputs"].items():
            self.assertEqual(sha((PACKET / "harness" / name).read_bytes()), digest, name)

    def test_both_copies_match_and_changes_are_refused(self):
        records = self.doc["records"]
        self.assertEqual([r["start"] for r in records], [0x2BBA100, 0x548F430])
        for r in records:
            size = r["end"] - r["start"]
            code = self.bodies[r["source_offset"]:r["source_offset"] + size]
            target = node_bytes(r["start"], r["end"])
            self.assertEqual((size, sha(code), sha(target)), (3191, r["source_body_sha256"], r["target_body_sha256"]))
            got = byte_progress.compare(code, target, r["relocations"])
            self.assertTrue(got["relocation_qualified"])
            self.assertEqual((got["equal_non_relocation_bytes"], got["non_relocation_bytes"]), (3067, 3067))
            fields = {x["offset"] + i for x in r["relocations"] for i in range(4)}
            for i in range(0, size, 41):
                if i in fields:
                    continue
                bad = bytearray(code)
                bad[i] ^= 1
                self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], hex(i))
            short = [x for x in r["relocations"] if x["offset"] != 0x96]
            self.assertFalse(byte_progress.compare(code, target, short)["relocation_qualified"])

    def test_registry_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/five-bole-large-1225.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        for r in self.doc["records"]:
            w, = packet_rows(ROOT, [rows[r["start"]]], PACKET.name)
            self.assertEqual((w["end"], w["source"]["offset"], w["source"]["body_sha256"]), (r["end"], r["source_offset"], r["source_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
