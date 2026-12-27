"""Replay and controls for RE-008-i3928-exchange-user-known-115."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-exchange-user-known-115"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def load():
    spec = importlib.util.spec_from_file_location("exchange_user_known_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExchangeUserKnown(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_replay_and_bit_flips(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.mod.check()
        self.assertEqual(out.getvalue().count("unmasked one-bit flips rejected"), 3)

    def test_registry_rows_equal_the_packet(self):
        rows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"].startswith(self.mod.PREFIX)}
        self.assertEqual(sorted(rows), sorted(r["id"] for r in self.doc["records"]))
        for r in self.doc["records"]:
            w = rows[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"]), (r["start"], r["end"], "exchange"))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            self.assertNotIn("dependency", w)

    def test_call_fields_name_one_callee_each(self):
        seen = {}
        for r in self.doc["records"]:
            self.assertEqual(len(r["relocations"]), 4)
            for c in r["calls"]:
                self.assertEqual(seen.setdefault(c["harness_symbol"], c["node115_callee"]), c["node115_callee"])
        self.assertEqual(sorted(set(seen.values())), sorted(hex(v) for v in self.mod.CALLEES.values()))

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/comp.rs', 'harness/src/ex.rs', 'harness/src/main.rs', 'harness/src/types.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
