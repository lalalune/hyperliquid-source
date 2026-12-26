"""RE-011 issue 3922: evm-rpc boxed async handler future vtables of node 115 as data windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-future-vtables"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import vtables  # noqa: E402
import byte_progress  # noqa: E402


class EvmRpcFutureVtables115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'probe-src/probe.rs', 'probe.bin', 'records.json', 'target.json', 'vtables.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(vtables.verify(), (17, 17, 0))
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["probe_vtables"], 14)
        self.assertTrue(all(len(r["readers"]) >= 1 for r in doc["records"]))

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-evm-rpc-future-vtable-")]
        self.assertEqual(len(mine), 17)
        self.assertEqual(sum(r["bytes"] for r in mine), 544)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 16 and r["component"] == "evm-rpc"
                            and not r.get("dependency") and r["section"] == ".data.rel.ro" for r in mine))


if __name__ == "__main__":
    unittest.main()
