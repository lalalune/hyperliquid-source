import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-json-value-serialize"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

EXPECTED = [(0x4ec8170, 469, 413, 14), (0x4ec9510, 1116, 904, 53), (0x4ec8350, 556, 476, 20), (0x4ec8580, 589, 501, 22), (0x4ec87d0, 527, 455, 18), (0x4ec9310, 504, 440, 16), (0x4ec9970, 530, 458, 18), (0x4ec9b90, 559, 479, 20)]


def target_body(start, end):
    from elf_index import sections
    data = NODE.read_bytes()
    for s in sections(data):
        if s["address"] and s["address"] <= start and end <= s["address"] + s["size"]:
            return data[s["offset"] + start - s["address"]:s["offset"] + end - s["address"]]
    raise ValueError(hex(start))


class ConsensusJsonValueSerialize115(unittest.TestCase):
    def setUp(self):
        self.recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'harness/app/build.rs', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/cons/Cargo.toml', 'harness/cons/src/lib.rs', 'harness/vendor/foldhash-0.2.0/Cargo.toml', 'harness/vendor/foldhash-0.2.0/Cargo.toml.orig', 'harness/vendor/foldhash-0.2.0/LICENSE', 'harness/vendor/foldhash-0.2.0/README.md', 'harness/vendor/foldhash-0.2.0/src/convenience.rs', 'harness/vendor/foldhash-0.2.0/src/fast.rs', 'harness/vendor/foldhash-0.2.0/src/lib.rs', 'harness/vendor/foldhash-0.2.0/src/quality.rs', 'harness/vendor/foldhash-0.2.0/src/seed.rs', 'offline.log', 'README.md', 'records.json', 'variants.py', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_archive_has_no_target_bytes_in_relocation_fields(self):
        self.assertEqual([(r["start"], r["end"] - r["start"], len(r["relocations"])) for r in self.recs],
                         [(s, n, k) for s, n, _, k in EXPECTED])
        for r in self.recs:
            part = self.body[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
            self.assertEqual(hashlib.sha256(part).hexdigest(), r["source_body_sha256"])
            for f in r["relocations"]:
                self.assertEqual(part[f["offset"]:f["offset"] + 4], bytes(4))

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_relocation_qualified_and_mutations(self):
        for r, (_, n, equal, _) in zip(self.recs, EXPECTED):
            part = self.body[r["source_offset"]:r["source_offset"] + n]
            actual = target_body(r["start"], r["end"])
            fields = r["relocations"]
            res = compare(part, actual, fields)
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual((res["equal_non_relocation_bytes"], res["non_relocation_bytes"]), (equal, equal))
            masked = set(o for f in fields for o in range(f["offset"], f["offset"] + 4))
            for i in range(0, n, 7):
                bad = bytearray(part)
                bad[i] ^= 0x80
                self.assertEqual(compare(bytes(bad), actual, fields)["relocation_qualified"], i in masked, i)

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 8 windows, 4850 B", r.stdout)


if __name__ == "__main__":
    unittest.main()
