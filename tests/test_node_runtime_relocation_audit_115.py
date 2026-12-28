"""RE-012 #3927: the relocation fields of the compared node-runtime windows."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-relocation-audit"


def load(name):
    spec = spec_from_file_location("runtime_" + name, PACKET / (name + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NodeRuntimeRelocationAudit115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fields_and_changed_inputs(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("windows 870, windows without a finding 870", run.stdout)
        self.assertIn("PASS, 8 of 8 changed inputs noticed", run.stdout)

    def test_linked_rows_match_the_original_packets(self):
        audit = load("verify")
        doc = json.loads((PACKET / "records.json").read_bytes())
        windows = {w["start"]: w for w in doc["windows"]}
        counts = {
            0x2AAA360: 3, 0x2AAF620: 4, 0x2CBFC40: 8, 0x2DF6A20: 4,
            0x2D4A160: 1, 0x38DBB20: 1, 0x4D9C550: 1, 0x2AC07C0: 8,
            0x2CA4090: 19, 0x2CC02D0: 98, 0x4EC71B0: 73, 0x5A49FD0: 23, 0x5B2A130: 30,
        }
        for start, count in counts.items():
            with self.subTest(start=hex(start)):
                win = windows[start]
                evidence = PACKET.parent / win["evidence"]
                filename = "comparison.json" if count == 1 else "records.json"
                rows = audit.placement_rows(dict(start=start, evidence=str(evidence / filename)))
                self.assertEqual(len(rows), count)
                self.assertEqual(rows, win["rows"])
        self.assertEqual(sum(counts.values()), 273)
        self.assertTrue(all(not w["different"] for w in windows.values()))

    def test_table_inputs_and_corruption(self):
        tables = load("tables")
        image = tables.load_target()
        doc, data, shard = tables.measure(image)
        self.assertEqual(doc, json.loads((PACKET / "tables.json").read_bytes()))
        self.assertEqual(data, (PACKET / "tables.bin").read_bytes())
        self.assertEqual(shard, json.loads(tables.SHARD.read_bytes()))
        self.assertEqual((len(doc["tables"]), len(data)), (30, 744))
        self.assertEqual(sum(len(r["cases"]) for r in doc["tables"]), 186)
        self.assertNotIn(0x938EE8, {r["table"] for r in doc["tables"]})
        sources = tables.records()
        funcs = sources[tables.ACCEPT]["functions"]
        with patch.object(tables, "records", return_value={tables.ACCEPT: sources[tables.ACCEPT]}):
            # An in-range but wrong case, a non-boundary and a displaced base.
            field, base, offsets = funcs[0][2][0]
            for address, first, why in ((base, offsets[1], "table bytes"),
                                        (base, 2, "case boundary"),
                                        (base+4, offsets[0], "table reference")):
                funcs[0][2][0] = (field, address, [first, *offsets[1:]])
                with self.assertRaisesRegex(ValueError, why):
                    tables.measure(image)
