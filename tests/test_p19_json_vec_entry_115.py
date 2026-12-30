"""Node 115 serde_json serialize_entry with Vec<T> values: committed evidence, registry rows and corruption controls."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p19-json-vec-entry"


def load_census():
    sys.path.insert(0, str(PACKET))
    try:
        for name in ("objects", "target"):
            sys.modules.pop(name, None)
        spec = importlib.util.spec_from_file_location("p19_jsonvecentry_census", PACKET / "census.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(PACKET))
        for name in ("objects", "target"):
            sys.modules.pop(name, None)


class P19JsonVecEntry(unittest.TestCase):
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

    def test_only_serialize_entry_is_credited(self):
        name = "_ZN10serde_core3ser12SerializeMap15serialize_entry17h0d029db1e205e4c2E"
        self.assertEqual(self.census.upstream(name, "p19sv-abc.p19sv.1234-cgu.0"), "serde_json")
        self.assertIsNone(self.census.upstream(name, "serde_json-abc.cgu.0"))
        self.assertTrue(all(r["crate"] == "serde_json" for r in self.rows))
        self.assertEqual([(r["start"], r["stride"]) for r in self.rows],
                         [(0x506ff00, 296), (0x50714d0, 304), (0x508ecb0, 288), (0x5095d50, 232), (0x509e370, 248)])
        self.assertTrue(all(r["end"] - r["start"] == 654 for r in self.rows))

    def test_copy_entry_replaced_and_owner_components(self):
        copies = json.loads((ROOT / "research/byte-windows/exact-copies-differing-callees.json").read_text())["windows"]
        self.assertNotIn("node115-dcopy-50714d0", [w["id"] for w in copies])
        shard = json.loads((ROOT / self.census.SHARD).read_text())["windows"]
        self.assertEqual([w["component"] for w in shard], ["node-runtime", "evm", "evm", "orderbook", "abci"])

    def test_operands_resolve(self):
        for row in self.rows:
            roles = sorted(o.get("label_role") for o in row["operands"] if o.get("label_role"))
            self.assertEqual(roles, ["same"] * 8)

    def test_manifest(self):
        listed = dict(reversed(x.split("  ", 1)) for x in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = [p for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"]
        self.assertEqual(set(listed), set(p.relative_to(PACKET).as_posix() for p in files))
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-p19-json-vec-entry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'objects.py', 'offline.log', 'records.json', 'target.py'])
        for name, value in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), value, name)


if __name__ == "__main__":
    unittest.main()
