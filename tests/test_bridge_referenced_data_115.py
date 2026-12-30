"""RE-011 #3917: compiled data sections that the bridge functions of node #115 reference."""
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-referenced-data"
SHARD = ROOT / "research/data-windows/bridge-3917-referenced-data.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

spec = importlib.util.spec_from_file_location("bridge_referenced_data", PACKET / "data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)


class BridgeReferencedData115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = data.Node()
        cls.facts = json.loads((PACKET / "facts.json").read_text())
        cls.doc = json.loads((PACKET / "windows.json").read_text())
        cls.rows = json.loads(SHARD.read_text())["data_windows"]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-referenced-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.log', 'build.sh', 'data.bin', 'data.py', 'destinations.json', 'event_type.rs', 'facts.json', 'facts.py', 'offline.log', 'sources.py', 'users.json', 'windows.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "data.py"), "--check"], cwd=ROOT, capture_output=True, text=True,
                             check=True).stdout
        self.assertTrue(out.endswith("PASS\n"))
        self.assertEqual(out, (PACKET / "offline.log").read_text().split("\n", 1)[1])
        summary = self.doc["summary"]
        self.assertEqual((summary["functions"], summary["windows"], summary["bytes"]), (34, 94, 1701))
        self.assertEqual((summary["destinations"], summary["not_covered"]), (100, []))
        self.assertEqual(summary["controls"]["bit_flips"], 1701)

    def test_rows_compare_equal(self):
        blob = (PACKET / "data.bin").read_bytes()
        known = {int(w["address"], 16): w for w in self.doc["windows"]}
        for row in self.rows:
            w, src = known[row["address"]], row["source"]
            body = blob[src["offset"]:src["offset"] + src["length"]]
            result = byte_progress.compare_data(body, self.node.read(row["address"], row["size"]), w["relocations"],
                                                {k: (8, v) for k, v in self.node.relative.items()}, row["address"])
            self.assertTrue(result["raw_equal"], row["id"])
            for bad in ([dict(r, addend=r["addend"] + 1) for r in w["relocations"]], w["relocations"][1:]):
                if w["relocations"]:
                    with self.assertRaises(ValueError):
                        byte_progress.compare_data(body, self.node.read(row["address"], row["size"]), bad,
                                                   {k: (8, v) for k, v in self.node.relative.items()}, row["address"])

    def test_every_destination_is_registered(self):
        spans = data.others() + [(r["address"], r["address"] + r["size"]) for r in self.rows]
        for _, va, users in json.loads((PACKET / "destinations.json").read_text()):
            self.assertTrue(any(a <= int(va, 16) < b for a, b in spans), va)

    def test_corruptions(self):
        def rejected(obj, facts=self.facts):
            try:
                va, body, _, basis = data.place(self.node, facts, obj)
                return self.node.read(va, len(body)) != body or hex(va) != obj["address"]
            except ValueError:
                return True

        for good in self.facts["objects"]:
            self.assertFalse(rejected(good), good["address"])
            moved = copy.deepcopy(good)
            moved["uses"][0]["addend"] -= 1
            self.assertTrue(rejected(moved), good["address"])
            changed = copy.deepcopy(good)
            changed["bytes"] = "%02x" % (int(good["bytes"][:2], 16) ^ 1) + good["bytes"][2:]
            self.assertTrue(rejected(changed), good["address"])
            for i, r in enumerate(good["relocations"]):
                if r["kind"] == 2:
                    label = copy.deepcopy(good)
                    label["relocations"][i]["value"] += 1
                    self.assertTrue(rejected(label), good["address"])
        body = copy.deepcopy(self.facts)
        first = next(iter(body["bodies"].values()))
        first["body"] = "%02x" % (int(first["body"][:2], 16) ^ 1) + first["body"][2:]
        with self.assertRaises(ValueError):
            data.functions(self.node, body)


if __name__ == "__main__":
    unittest.main()
