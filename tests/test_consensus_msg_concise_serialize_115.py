import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-msg-concise-serialize"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402


def target_body(start, end):
    from elf_index import sections
    data = NODE.read_bytes()
    for s in sections(data):
        if s["address"] and s["address"] <= start and end <= s["address"] + s["size"]:
            return data[s["offset"] + start - s["address"]:s["offset"] + end - s["address"]]
    raise ValueError(hex(start))


class MsgConciseSerialize115(unittest.TestCase):
    def setUp(self):
        self.rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_archive_has_no_target_bytes_in_relocation_fields(self):
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), self.rec["source_body_sha256"])
        self.assertEqual(len(self.body), 430)
        self.assertEqual([r["offset"] for r in self.rec["relocations"]], [39, 63, 70, 91, 115, 122, 146, 170, 177, 201, 225, 232, 256, 276, 283, 307, 331, 338, 362, 386, 393, 417])
        for r in self.rec["relocations"]:
            self.assertEqual(self.body[r["offset"]:r["offset"] + 4], bytes(4))

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_relocation_qualified_and_mutations(self):
        actual = target_body(self.rec["start"], self.rec["end"])
        fields = self.rec["relocations"]
        res = compare(self.body, actual, fields)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual((res["equal_non_relocation_bytes"], res["non_relocation_bytes"]), (342, 342))
        masked = set(o for f in fields for o in range(f["offset"], f["offset"] + 4))
        for i in range(len(self.body)):
            bad = bytearray(self.body)
            bad[i] ^= 0x80
            self.assertEqual(compare(bytes(bad), actual, fields)["relocation_qualified"], i in masked, i)

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 1 window, 430 B", r.stdout)


if __name__ == "__main__":
    unittest.main()
