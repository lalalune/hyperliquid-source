"""RE-002 #11390: std rows 0x22f3160 and 0x29aef60 registered from a revm-database 41.0.0 build."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-i11390-std-or-default"
import sys
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

ROWS = {0x22F3160: ("node115-i3929-hse2-22f3160", 535, 471), 0x29AEF60: ("node115-i3929-hse2-29aef60", 766, 706)}


def node_text(a, n):
    from elftools.elf.elffile import ELFFile
    with open(ROOT / "artifacts/node/115/hl-node", "rb") as f:
        e = ELFFile(f)
        s = e.get_section_by_name(".text")
        f.seek(s["sh_offset"] + a - s["sh_addr"])
        return f.read(n)


class StdOrDefault115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((HERE / "records.json").read_text())
        cls.blob = (HERE / "bodies.bin").read_bytes()
        cls.reg = byte_progress.load_registry(ROOT)
        cls.starts = {w["start"]: w for w in cls.reg["windows"] if w["target"] == "node115"}

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-i11390-std-or-default/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'check.py', 'offline.log', 'records.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((HERE / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_rows_relocation_qualified(self):
        self.assertEqual(sorted(r["start"] for r in self.doc["records"]), sorted(ROWS))
        for r in self.doc["records"]:
            wid, size, outside = ROWS[r["start"]]
            body = self.blob[r["source_offset"]:r["source_offset"] + size]
            code = node_text(r["start"], size)
            self.assertEqual(hashlib.sha256(body).hexdigest(), r["source_body_sha256"])
            self.assertEqual(hashlib.sha256(code).hexdigest(), r["target_body_sha256"])
            fields = [dict(offset=x["offset"], kind=x["kind"], addend=x["addend"]) for x in r["relocations"]]
            stats = byte_progress.compare(body, code, fields)
            self.assertTrue(stats["relocation_qualified"])
            self.assertEqual(stats["equal_non_relocation_bytes"], outside)
            self.assertEqual({x["result"] for x in r["relocations"]} - {"equal", "open"}, set())
            bad = bytes([body[0] ^ 1]) + body[1:]
            self.assertFalse(byte_progress.compare(bad, code, fields)["relocation_qualified"])

    def test_registry_points_here(self):
        rr = ReplacedRows(ROOT, self.reg)
        prefix = "research/work-items/RE-002-node115-i11390-std-or-default/"
        for i, r in enumerate(sorted(self.doc["records"], key=lambda r: r["start"])):
            wid, size, _ = ROWS[r["start"]]
            w = rr.pinned(self.starts[r["start"]], lambda row: row["evidence"].startswith(prefix),
                          same=("target", "start", "end", "target_body_sha256", "dependency"))
            self.assertEqual(w["id"], wid)
            self.assertEqual((w["start"], w["end"]), (r["start"], r["start"] + size))
            self.assertNotIn("unmatched", w["label"])
            self.assertEqual(w["dependency"], "rust-std")
            self.assertEqual(w["source"]["path"], "research/work-items/RE-002-node115-i11390-std-or-default/bodies.bin")
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
        for name in ("bodies.bin", "records.json"):
            path = HERE / name
            self.assertEqual(self.reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
