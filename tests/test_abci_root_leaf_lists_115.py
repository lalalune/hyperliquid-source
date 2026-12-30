"""RE-009 issue 3923: u64 leaf descriptor and one-leaf lists of the abci state-root visitors."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-root-leaf-lists"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import descriptors  
import leaves  # noqa: E402
import copies  # noqa: E402
import byte_progress  # noqa: E402


class AbciRootLeafLists115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-root-leaf-lists/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'copies.json', 'copies.py', 'descriptors.bin', 'descriptors.json', 'descriptors.py', 'leaves.py', 'locus-successor.log', 'offline.log', 'probe.bin', 'records.json', 'target.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        leaves.verify()
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual([r["address"] for r in doc["records"]], ["0x648e1f0", "0x648e5d8", "0x648e5e8"])
        self.assertEqual(sum(len(r["relocations"]) for r in doc["records"]), 6)

    def test_owner_rule_snapshot(self):
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(path.read_text()).get("windows", []):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        refs = {r["address"]: r for r in json.loads((PACKET / "target.json").read_text())["records"]}
        self.assertEqual({a: r["code_references"] for a, r in refs.items()},
                         {"0x648e1f0": 27, "0x648e5d8": 66, "0x648e5e8": 66})
        for r in refs.values():
            self.assertEqual(len(r["windows"]), r["code_references"])
            for w in r["windows"]:
                self.assertEqual(windows.get(w), ("abci", None), w)

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-abci-root-leaf-") and "-u64-copy-" not in r["id"]]
        self.assertEqual(len(mine), 1)
        self.assertEqual(sum(r["bytes"] for r in mine), 40)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "abci" and not r.get("dependency")
                            and r["section"] == ".data.rel.ro" for r in mine))
        self.assertEqual(sum(r["relocation_bytes"] for r in mine), 8 * 2)

    def test_descriptors(self):
        doc, kept = descriptors.verify()
        self.assertEqual(len(doc["records"]), 83)
        self.assertEqual(len(kept), 74)
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-abci-root-descriptor-")]
        self.assertEqual(len(mine), 74)
        self.assertEqual(sum(r["bytes"] for r in mine), 2960)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "abci" and not r.get("dependency") for r in mine))


    def test_locus_descriptor_successor(self):
        doc = json.loads((PACKET / "copies.json").read_text())
        old = next(r for r in doc["records"] if r["address"] == "0x6473ff8")["code_references"]
        rows = [("abci", None, r["window"] or descriptors.LOCUS_CODE, int(r["site"], 16)) for r in old]
        descriptors.check_locus_sites(rows, old)
        for bad in [("exchange", None, descriptors.LOCUS_CODE, 0x3b83024),
                    ("abci", "rust-std", descriptors.LOCUS_CODE, 0x3b83024),
                    ("abci", None, descriptors.LOCUS_DATA, 0x3b83024),
                    ("abci", None, descriptors.LOCUS_CODE, 0x3b83025)]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                descriptors.check_locus_sites([bad, *rows[1:]], old)
        with self.assertRaises(ValueError):
            descriptors.check_locus_sites(rows[:-1], old)
        with self.assertRaises(ValueError):
            descriptors.check_locus_sites(rows, [old[0], old[0], *old[2:]])

    def test_u64_descriptor_copies(self):
        doc, kept = copies.verify()
        self.assertEqual(len(doc["records"]), 33)
        self.assertEqual(len(kept), 24)
        inventory = {}
        for line in (ROOT / "research/work-items/RE-009-node115-abci-function-inventory/inventory.tsv").read_text().splitlines()[1:]:
            row = line.split(chr(9))
            inventory[row[0]] = row[6]
        windows = {}
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(path.read_text()).get("windows", []):
                if w.get("target") == "node115":
                    windows.setdefault(w["id"], (w["component"], w.get("dependency")))
        for r in kept:
            for ref in r["code_references"]:
                if ref["window"].startswith("inventory-"):
                    self.assertEqual(inventory.get("0x" + ref["window"][10:]), "component:abci", (r["address"], ref["site"]))
                else:
                    self.assertEqual(windows.get(ref["window"]), ("abci", None), (r["address"], ref["site"]))

    def test_u64_descriptor_copy_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-abci-root-leaf-u64-copy-")]
        self.assertEqual(len(mine), 24)
        self.assertEqual(sum(r["bytes"] for r in mine), 960)
        self.assertTrue(all(r["raw_equal"] and r["relocation_bytes"] == 16 and r["component"] == "abci" for r in mine))

if __name__ == "__main__":
    unittest.main()
