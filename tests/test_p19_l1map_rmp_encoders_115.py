"""Node 115 L1Map rmp-serde encoder census: committed evidence, registry rows and corruption controls."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p19-l1map-rmp-encoders"


def load_census():
    sys.path.insert(0, str(PACKET))
    try:
        for name in ("objects", "target"):
            sys.modules.pop(name, None)
        spec = importlib.util.spec_from_file_location("p19_census", PACKET / "census.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(PACKET))
        for name in ("objects", "target"):
            sys.modules.pop(name, None)


class P19Encoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.rows = cls.census.load()

    def test_committed_evidence(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.census.verify()

    def test_registry_rows(self):
        shard = json.loads((ROOT / self.census.SHARD).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["target_body_sha256"]) for w in shard],
                         [(r["start"], r["end"], r["target_body_sha256"]) for r in self.rows])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in shard))

    def test_changed_code_byte_is_rejected(self):
        target = self.census.Target()
        blob = (PACKET / "bodies.bin").read_bytes()
        for row in self.rows[:5]:
            size = row["end"] - row["start"]
            body = bytearray(blob[row["source_offset"]:row["source_offset"] + size])
            field = set(i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4))
            body[next(i for i in range(size) if i not in field)] ^= 1
            result = self.census.compare(bytes(body), target.at(row["start"], size), row["relocations"])
            self.assertFalse(result["relocation_qualified"])

    def test_stand_in_impls_are_not_credited(self):
        self.assertIsNone(self.census.upstream("_ZN7p19_lib1_68_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$p19_lib..Ed$GT$9serialize17h126e5ba0d0277d7aE"))
        self.assertTrue(all(r["crate"] in ("rmp_serde", "serde_core") for r in self.rows))

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/e0/Cargo.toml', 'harness/e0/src/lib.rs', 'harness/e1/Cargo.toml', 'harness/e1/src/lib.rs', 'harness/e2/Cargo.toml', 'harness/e2/src/lib.rs', 'harness/e3/Cargo.toml', 'harness/e3/src/lib.rs', 'harness/e4/Cargo.toml', 'harness/e4/src/lib.rs', 'harness/e5/Cargo.toml', 'harness/e5/src/lib.rs', 'harness/e6/Cargo.toml', 'harness/e6/src/lib.rs', 'harness/e7/Cargo.toml', 'harness/e7/src/lib.rs', 'harness/e8/Cargo.toml', 'harness/e8/src/lib.rs', 'harness/e9/Cargo.toml', 'harness/e9/src/lib.rs', 'harness/f0/Cargo.toml', 'harness/f0/src/lib.rs', 'harness/f1/Cargo.toml', 'harness/f1/src/lib.rs', 'harness/f2/Cargo.toml', 'harness/f2/src/lib.rs', 'harness/f3/Cargo.toml', 'harness/f3/src/lib.rs', 'harness/f4/Cargo.toml', 'harness/f4/src/lib.rs', 'harness/g0/Cargo.toml', 'harness/g0/src/lib.rs', 'harness/g1/Cargo.toml', 'harness/g1/src/lib.rs', 'harness/g2/Cargo.toml', 'harness/g2/src/lib.rs', 'harness/g3/Cargo.toml', 'harness/g3/src/lib.rs', 'harness/g4/Cargo.toml', 'harness/g4/src/lib.rs', 'harness/g5/Cargo.toml', 'harness/g5/src/lib.rs', 'harness/g7/Cargo.toml', 'harness/g7/src/lib.rs', 'harness/g8/Cargo.toml', 'harness/g8/src/lib.rs', 'harness/g9/Cargo.toml', 'harness/g9/src/lib.rs', 'harness/lib/Cargo.toml', 'harness/lib/src/lib.rs', 'objects.py', 'offline.log', 'records.json', 'target.py'])
        listed = dict(reversed(x.split("  ", 1)) for x in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = [p for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"]
        self.assertEqual(set(listed), set(p.relative_to(PACKET).as_posix() for p in files))
        for name, value in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), value, name)


if __name__ == "__main__":
    unittest.main()
