import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-l1map-rmp-bool"
spec = importlib.util.spec_from_file_location("l1map_rmp_bool", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class SequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.doc, cls.models = census.load()
        cls.matches = [(r["start"], r["model"]) for r in cls.doc["records"]]

    def test_population(self):
        records, placed = census.replay(self.image, self.models, self.matches)
        text, bodies = census.document(self.models, records, placed)
        self.assertEqual(text, (PACKET / "records.json").read_bytes())
        self.assertEqual(bodies, (PACKET / "bodies.bin").read_bytes())
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual((len(records), len(placed)), (2, 1550))
        shard = json.loads((ROOT / census.SHARD).read_bytes())["windows"]
        self.assertEqual(shard, census.windows(self.models, records))

    def test_every_function_is_vendored_rmp_serde(self):
        kinds = []
        for record in self.doc["records"]:
            symbol = self.models[record["model"]]["symbol"]
            self.assertIn("rmp_serde", symbol)
            if "11collect_seq" in symbol:
                kinds.append("seq")
                self.assertEqual([p.split("z_vendor/")[1] for p in record["locations"]], ["rmp-serde/src/encode.rs:525:17"])
            else:
                kinds.append("field")
                self.assertIn("serialize_field", symbol)
        self.assertEqual(sorted(kinds), ["field", "seq"])

    def test_windows_do_not_overlap_others(self):
        taken = census.occupied()
        self.assertFalse([r["start"] for r in self.doc["records"] if taken(r["start"], r["end"])])

    def check(self, body, code, fields):
        return census.compare(body, code, census.plain(fields))["relocation_qualified"]

    def test_controls(self):
        flips = 0
        for record in self.doc["records"]:
            model = self.models[record["model"]]
            body, fields = model["body"], model["fields"]
            code = self.image.read(record["start"], record["end"])
            self.assertTrue(self.check(body, code, fields))
            masked = {f[0] + i for f in fields for i in range(4)}
            at = next(i for i in range(len(body) // 2, len(body)) if i not in masked)
            changed = bytearray(body)
            changed[at] ^= 1
            self.assertFalse(self.check(bytes(changed), code, fields))
            moved = self.image.read(record["start"] + 1, record["end"] + 1)
            self.assertFalse(self.check(body, moved, fields))
            needed = next(f for f in fields if body[f[0]:f[0]+4] != code[f[0]:f[0]+4])
            self.assertFalse(self.check(body, code, [f for f in fields if f != needed]))
            flips += 1
        self.assertEqual(flips, 2)

    def test_wrong_extent_is_refused(self):
        start, model = self.matches[0]
        with self.assertRaises(SystemExit):
            census.replay(self.image, self.models, [(start + 16, model)])

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = dict(reversed(line.split("  ", 1)) for line in lines)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"}
        self.assertEqual(set(listed), files)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-l1map-rmp-bool/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/lib/Cargo.toml', 'harness/lib/src/l1_map.rs', 'harness/lib/src/lib.rs', 'harness/lib/src/ring_map.rs', 'harness/ring_f/Cargo.toml', 'harness/ring_f/src/lib.rs', 'offline.log', 'placed.bin', 'records.json'])
        for name, sha in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), sha, name)


if __name__ == "__main__":
    unittest.main()
