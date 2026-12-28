"""RE-004 #3913: 18 fees windows compiled for the types and field names of #115."""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-right-instances"
sys.path[:0] = [str(PACKET), str(ROOT / "tests"), str(ROOT / "tools")]
import census  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class RightInstances(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-right-instances/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.py', 'keys.py', 'newtypes/Cargo.toml', 'newtypes/src/lib.rs', 'offline.log', 'pairs/Cargo.toml', 'pairs/src/main.rs', 'plan.json', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "census.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("18 windows equal #115 outside 97 relocation fields; 31 compiled constants are what #115 has there, 0 have no check", out.stdout)

    def test_the_text_of_the_former_type_is_refused(self):
        image = census.engine.Image()
        former = {"Discount": "Question", "RawVlm": "TwapId"}
        seen = 0
        for r in self.records:
            for x in r["relocations"]:
                text = bytes.fromhex(x.get("data_hex", "")).decode()
                if text in former:
                    bad = copy.deepcopy(x)
                    bad["data_hex"] = former[text].encode().hex()
                    self.assertEqual(census.contents(image, r["start"], [x]), (1, 0, 0))
                    self.assertEqual(census.contents(image, r["start"], [bad]), (0, 1, 0), hex(r["start"]))
                    seen += 1
        self.assertEqual(seen, 6)

    def test_registry_rows(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        chain, rows = ReplacedRows(ROOT, registry), {}
        mine = {r["start"]: (i, r) for i, r in enumerate(self.records)}
        for path in registry["shards"]:
            for w in json.loads((ROOT / path).read_text())["windows"]:
                if w["target"] == "node115" and w["start"] in mine:
                    rows[w["start"]] = w
        self.assertEqual(rows.keys(), mine.keys())
        same = ("id", "target", "start", "end", "target_body_sha256")  # an owner change keeps the body
        for start, w in rows.items():
            i, r = mine[start]
            row = chain.pinned(w, lambda old: old["evidence"].startswith("research/work-items/" + PACKET.name), same=same)
            self.assertEqual(row["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertIn("prior_candidate", row)


if __name__ == "__main__":
    unittest.main()
