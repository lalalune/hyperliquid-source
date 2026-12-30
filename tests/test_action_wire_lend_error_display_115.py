import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-lend-error-display"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402


class ActionWireLendErrorDisplay115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def body(self, r):
        return self.blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-lend-error-display/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/build.rs', 'harness/app/src/main.rs', 'harness/lend/Cargo.toml', 'harness/lend/src/lib.rs', 'harness/units/Cargo.toml', 'harness/units/src/lib.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        listed = set()
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            listed.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertTrue({"records.json", "bodies.bin", "verify.py", "targets.json", "offline.log"} <= listed)

    def test_records(self):
        self.assertEqual(len(self.records), 3)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.records), 459)
        self.assertEqual(len(self.blob), 459)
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
            for i in range(len(body)):
                bad = bytearray(body)
                bad[i] ^= 0x80
                self.assertEqual(compare(bytes(bad), actual, fields)["relocation_qualified"], i in masked)


if __name__ == "__main__":
    unittest.main()
