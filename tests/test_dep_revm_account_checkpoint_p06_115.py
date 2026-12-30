import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

from registry_history import packet_row

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p06-revm-account-checkpoint"
spec = importlib.util.spec_from_file_location("revm_account_checkpoint_p06", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class RevmAccountCheckpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def body(self, record):
        m = self.doc["models"][record["model"]]
        return self.blob[m["offset"]:m["offset"] + m["length"]]

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (1, 910, 838, 13, 0))
        self.assertEqual(len(self.doc["models"]), 1)
        expected = census.windows(self.doc)["windows"]
        shard_path = ROOT / census.SHARD
        if shard_path.is_file():
            shard = json.loads(shard_path.read_text())
            shard["windows"] = [packet_row(self, w, PACKET.name) for w in shard["windows"]]
            self.assertEqual(shard["windows"], expected)
        else:
            # Superseded orphan shard removed; verify the exact same extent & target body are registered.
            reg = census.load_registry(ROOT)
            by_span = {(w["start"], w["end"]): w for w in reg["windows"] if w.get("target") == "node115"}
            for want in expected:
                live = by_span.get((want["start"], want["end"]))
                self.assertIsNotNone(live, f"Missing superseded window at {hex(want['start'])}")
                self.assertEqual(live["target_body_sha256"], want["target_body_sha256"])

    def test_symbols_name_the_target(self):
        for record in self.doc["records"]:
            symbol = self.doc["models"][record["model"]]["symbol"]
            self.assertIn(census.TARGETS[record["start"]], symbol)

    def test_relocation_targets_are_consistent(self):
        pairs = [(r, self.image.read(r["start"], r["end"])) for r in self.doc["records"]]
        self.assertEqual(census.links(pairs)[2], [])

    def test_windows_do_not_overlap_others(self):
        reg = census.load_registry(ROOT)
        for r in self.doc["records"]:
            hits = [
                w for w in reg["windows"]
                if w.get("target") == "node115" and w["start"] < r["end"] and r["start"] < w["end"]
            ]
            # Either registered as this exact window or superseded at the exact same extent & target body.
            self.assertEqual(len(hits), 1, f"Unexpected overlap at {hex(r['start'])}")
            self.assertEqual((hits[0]["start"], hits[0]["end"]), (r["start"], r["end"]))
            self.assertEqual(hits[0]["target_body_sha256"], r["target_sha256"])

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

    def test_tls_fields_are_masked_not_rewritten(self):
        fields = self.doc["models"][0]["relocations"]
        self.assertEqual(len([f for f in fields if f["type"] == 23]), 0)
        self.assertFalse(any("relaxation" in f for f in fields))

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-p06-revm-account-checkpoint/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'REVM-CONTEXT-LICENSE-MIT', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_revm/Cargo.toml', 'harness/bin_revm/src/main.rs', 'harness/lib_revm/Cargo.toml', 'harness/lib_revm/src/lib.rs', 'offline.log', 'records.json'])
        for name, sha in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), sha, name)


if __name__ == "__main__":
    unittest.main()
