import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-serde-json-newtype-variant"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402


class ConsensusJsonValueWriters115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def body(self, r):
        return self.blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-serde-json-newtype-variant/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/build.rs', 'harness/app/src/main.rs', 'harness/cons/Cargo.toml', 'harness/cons/src/lib.rs', 'harness/vendor/allocator-api2-0.2.18/Cargo.toml', 'harness/vendor/allocator-api2-0.2.18/LICENSE-APACHE', 'harness/vendor/allocator-api2-0.2.18/LICENSE-MIT', 'harness/vendor/allocator-api2-0.2.18/src/lib.rs', 'harness/vendor/allocator-api2-0.2.18/src/nightly.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/alloc/global.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/alloc/mod.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/alloc/system.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/boxed.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/macros.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/mod.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/raw_vec.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/slice.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/drain.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/into_iter.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/mod.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/partial_eq.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/set_len_on_drop.rs', 'harness/vendor/allocator-api2-0.2.18/src/stable/vec/splice.rs', 'harness/vendor/foldhash-0.2.0/Cargo.toml', 'harness/vendor/foldhash-0.2.0/Cargo.toml.orig', 'harness/vendor/foldhash-0.2.0/LICENSE', 'harness/vendor/foldhash-0.2.0/README.md', 'harness/vendor/foldhash-0.2.0/src/convenience.rs', 'harness/vendor/foldhash-0.2.0/src/fast.rs', 'harness/vendor/foldhash-0.2.0/src/lib.rs', 'harness/vendor/foldhash-0.2.0/src/quality.rs', 'harness/vendor/foldhash-0.2.0/src/seed.rs', 'harness/vendor/impl-serde-0.4.0/Cargo.toml', 'harness/vendor/impl-serde-0.4.0/src/lib.rs', 'harness/vendor/impl-serde-0.4.0/src/serialize.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        listed = set()
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            listed.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertTrue({"records.json", "bodies.bin", "verify.py", "targets.json", "offline.log"} <= listed)

    def test_records(self):
        self.assertEqual(len(self.records), 94)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.records), 47646)
        self.assertEqual(len(self.blob), 47646)
        for r in self.records:
            body = self.body(r)
            self.assertEqual(hashlib.sha256(body).hexdigest(), r["source_body_sha256"])
            self.assertEqual(len(r["destinations"]), len(r["relocations"]))
            for f in r["relocations"]:
                self.assertEqual(body[f["offset"]:f["offset"] + 4], bytes(4))

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_equal_outside_relocations_and_mutations(self):
        data = NODE.read_bytes()
        text = [s for s in sections(data) if s["name"] == ".text"][0]
        for r in self.records:
            at = text["offset"] + r["start"] - text["address"]
            actual = data[at:at + r["end"] - r["start"]]
            self.assertEqual(hashlib.sha256(actual).hexdigest(), r["target_body_sha256"])
            body = self.body(r)
            fields = r["relocations"]
            self.assertTrue(compare(body, actual, fields)["relocation_qualified"], hex(r["start"]))
            masked = set(o for f in fields for o in range(f["offset"], f["offset"] + 4))
            for i in range(0, len(body), 7):
                bad = bytearray(body)
                bad[i] ^= 0x80
                self.assertEqual(compare(bytes(bad), actual, fields)["relocation_qualified"], i in masked)


if __name__ == "__main__":
    unittest.main()
