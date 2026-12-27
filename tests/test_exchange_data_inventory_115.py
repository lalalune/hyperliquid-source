"""Exchange data inventory and link-packet data comparison for node 115 (issue 3919)."""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-data-inventory"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ExchangeDataInventory(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-data-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'data-inventory.tsv', 'data_inventory.py', 'describe/build.sh', 'describe/extract.py', 'describe/previous.json', 'describe/select.py', 'describe/symbols.json', 'describe2/build.sh', 'describe2/extract.py', 'describe2/previous.json', 'describe2/select.py', 'describe2/symbols.json', 'link-data.json', 'link_data.py', 'offline.log', 'summary.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_target(self):
        self.assertEqual(hashlib.sha256(NODE.read_bytes()).hexdigest(), SHA)

    def test_field_links_arms(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "data_inventory.py"), "--arms"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("field-links: 17 tables, 553 cells, 553 equal, 2212 bytes", run.stdout)

    def test_link_data_reproduces(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "link_data.py"), "--check"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("check equal", run.stdout)

    def test_link_data_summary(self):
        doc = json.loads((PACKET / "link-data.json").read_text())
        got = {k: v["fields"] for k, v in doc["summary"].items()}
        self.assertEqual(got["jump table / equal"], 1031)
        self.assertEqual(got["panic location / differs"], 24)
        self.assertEqual(got["string table / differs"], 12)
        self.assertNotIn("jump table / differs", got)

    def test_jump_cells_negative_control(self):
        """Shifting every arm by one byte makes every checked jump table differ."""
        sys.path.insert(0, str(PACKET))
        import link_data
        elf = link_data.Elf(NODE)
        doc = json.loads((ROOT / "research/work-items/RE-010-i3919-exchange-reader-links/symbols.json").read_text())
        frozen = json.loads((ROOT / "research/work-items/RE-010-i3919-exchange-reader-links/previous.json").read_text())
        checked = 0
        for win, w in zip(doc["windows"], frozen["windows"]):
            body = elf.read(w["start"], w["end"] - w["start"])
            for field in win["options"][0]["fields"]:
                if "jump" not in field:
                    continue
                rel, = struct.unpack_from("<i", body, field["offset"])
                at = w["start"] + field["offset"] + 4 + rel
                shifted = dict(field, jump=[[c, a + 1] for c, a in field["jump"]])
                self.assertEqual(link_data.check_field(elf, field, at, w["start"], {})[3], "equal")
                self.assertEqual(link_data.check_field(elf, shifted, at, w["start"], {})[3], "differs")
                checked += 1
        self.assertGreater(checked, 100)

    def test_inventory_totals(self):
        s = json.loads((PACKET / "summary.json").read_text())
        ex = s["exclusive"]
        self.assertEqual(ex["open_bytes"], ex["bytes"] - ex["equal_bytes"])
        rows = [l.split("\t") for l in (PACKET / "data-inventory.tsv").read_text().splitlines()[1:]]
        part = [r for r in rows if r[7] == "exclusive"]
        self.assertEqual(sum(int(r[1]) for r in part), ex["bytes"])
        self.assertEqual(sum(int(r[4]) for r in part), ex["equal_bytes"])
        self.assertEqual(sum(int(r[1]) for r in part if r[6] == "link packets build"), ex["equal_by_link_packets_bytes"])


if __name__ == "__main__":
    unittest.main()
