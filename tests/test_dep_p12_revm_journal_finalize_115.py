import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
PACKET = ROOT / "research/work-items/RE-002-i11389-p12-revm-journal-finalize"
spec = importlib.util.spec_from_file_location("revm_journal_finalize_p12", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class JournalFinalizeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def body(self, record):
        m = self.doc["models"][record["model"]]
        return self.blob[m["offset"]:m["offset"] + m["length"]]

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (2, 2568, 2435, 12, 3))
        self.assertEqual(len(self.doc["models"]), 1)
        shard = json.loads((ROOT / census.SHARD).read_text())
        shard["windows"] = as_registered(shard["windows"], PACKET.name)
        self.assertEqual(shard, census.windows(self.doc))

    def test_symbols_name_the_target(self):
        for record in self.doc["records"]:
            symbol = self.doc["models"][record["model"]]["symbol"]
            self.assertIn(census.TARGETS[record["start"]], symbol)

    def test_tls_field_is_one_offset(self):
        values = set()
        for r in self.doc["records"]:
            code = self.image.read(r["start"], r["end"])
            for f in r["relocations"]:
                if f["type"] == 23:
                    values.add(int.from_bytes(code[f["offset"]:f["offset"] + 4], "little", signed=True))
        self.assertEqual(len(values), 1)
        self.assertLess(values.pop(), 0)

    def test_relocation_targets_are_consistent(self):
        pairs = [(r, self.image.read(r["start"], r["end"])) for r in self.doc["records"]]
        self.assertEqual(census.links(pairs)[2], [])

    def test_windows_do_not_overlap_others(self):
        taken = census.occupied()
        self.assertFalse([r["start"] for r in self.doc["records"] if taken(r["start"], r["end"])])

    def test_controls(self):
        for record in self.doc["records"]:
            body, fields = self.body(record), record["relocations"]
            code = self.image.read(record["start"], record["end"])
            self.assertTrue(census.compare(body, code, fields)["relocation_qualified"])
            masked = {f["offset"] + i for f in fields for i in range(4)}
            at = next(i for i in range(len(body) // 2, len(body)) if i not in masked)
            changed = bytearray(body)
            changed[at] ^= 1
            self.assertFalse(census.compare(bytes(changed), code, fields)["relocation_qualified"])
            moved = self.image.read(record["start"] + 1, record["end"] + 1)
            self.assertFalse(census.compare(body, moved, fields)["relocation_qualified"])

    def test_wrong_extent_is_refused(self):
        doc = json.loads(json.dumps(self.doc))
        doc["records"][0]["start"] += 16
        with self.assertRaises(SystemExit):
            census.check(self.image, self.blob, doc)

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = dict(reversed(line.split("  ", 1)) for line in lines)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(listed), files)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-p12-revm-journal-finalize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'REVM-INTERPRETER-LICENSE-MIT', 'bodies.bin', 'build.sh', 'census.py', 'offline.log', 'records.json'])
        for name, sha in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), sha, name)


if __name__ == "__main__":
    unittest.main()
