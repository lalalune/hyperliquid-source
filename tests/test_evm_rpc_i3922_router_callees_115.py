"""RE-011 router helper objects and their #115 evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-011-i3922-router-callees-115"
NODE = ROOT / "artifacts/node/115/hl-node"
SHARD = ROOT / "research/byte-windows/evm-rpc-router-callees.json"


class RouterCallees(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-router-callees-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'lock.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_from_compiler_objects(self):
        doc = json.loads((HERE / "records.json").read_text())
        bodies = (HERE / "bodies.bin").read_bytes()
        self.assertEqual(doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(bodies), 1897)
        expected = {
            0x1D782C0: (0x2E38876, 336, 309, 308, 7, "vendored-crates:serde_json"),
            0x2502450: (0x2E37674, 752, 652, 652, 25, None),
            0x29F5F00: (0x2E38B89, 809, 725, 725, 21, "vendored-crates:http"),
        }
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([w["start"] for w in windows], [0x1D782C0, 0x29F5F00])
        lock, = [r for r in doc["records"] if r["start"] == 0x2502450]
        off = lock["source_offset"]
        self.assertEqual(hashlib.sha256(bodies[off:off+752]).hexdigest(), lock["source_body_sha256"])
        self.assertEqual((lock["caller"]["pc"], lock["end"] - lock["start"],
                          lock["comparison"]["raw_equal_bytes"],
                          lock["comparison"]["equal_non_relocation_bytes"], len(lock["relocations"]), None),
                         expected.pop(lock["start"]))
        self.assertEqual(lock["target_fde"]["cfi"], lock["source_fde"]["cfi"])
        pkt_ev = (HERE / "records.json").relative_to(ROOT).as_posix()
        for win in windows:
            orig = win
            while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["evidence"], pkt_ev)
            row = doc["records"][orig["relocations"]["pointer"][1]]
            self.assertEqual((row["start"], row["end"]), (win["start"], win["end"]))
            size = row["end"] - row["start"]
            source = orig["source"]
            off = source["offset"]
            self.assertEqual((off, size), (row["source_offset"], source["length"]))
            self.assertEqual(hashlib.sha256(bodies[off:off+size]).hexdigest(), source["body_sha256"])
            self.assertEqual(source["body_sha256"], row["source_body_sha256"])
            self.assertEqual(win["target_body_sha256"], row["target_body_sha256"])
            for key in ("range", "cfi", "sites"):
                self.assertEqual(row["target_fde"][key], row["source_fde"][key])
            stats = row["comparison"]
            self.assertTrue(stats["relocation_qualified"])
            self.assertEqual((row["caller"]["pc"], size, stats["raw_equal_bytes"],
                              stats["equal_non_relocation_bytes"], len(row["relocations"]),
                              win.get("dependency_identity")), expected.pop(row["start"]))
        self.assertFalse(expected)

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1 << 20, "node #115 missing")
    def test_target_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(HERE / "verify.py")],
                             cwd=ROOT, check=True, text=True, capture_output=True)
        self.assertIn(run.stdout, (HERE / "offline.log").read_text())
        self.assertIn("Rejected 1897 one-bit changes", run.stdout)


if __name__ == "__main__":
    unittest.main()
