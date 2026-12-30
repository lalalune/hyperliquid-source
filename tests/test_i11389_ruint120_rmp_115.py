import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p18-ruint120-rmp"
spec = importlib.util.spec_from_file_location("ruint120_rmp", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class Ruint120RmpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def body(self, record):
        m = self.doc["models"][record["model"]]
        return self.blob[m["offset"]:m["offset"] + m["length"]]

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (2, 1039, 903, 16, 0))
        self.assertEqual(len(self.doc["models"]), 2)
        shard = json.loads((ROOT / census.SHARD).read_text())
        self.assertEqual(shard, census.windows(self.doc))

    def test_symbols_name_the_target(self):
        for record in self.doc["records"]:
            symbol = self.doc["models"][record["model"]]["symbol"]
            self.assertIn(census.TARGETS[record["start"]], symbol)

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-p18-ruint120-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'RUINT-LICENSE-MIT', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/src/both.rs', 'harness/src/cases.rs', 'harness/src/decode.rs', 'harness/src/encode.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/tail.rs', 'offline.log', 'records.json', 'sweep_survey.py'])
        for name, sha in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), sha, name)


if __name__ == "__main__":
    unittest.main()
