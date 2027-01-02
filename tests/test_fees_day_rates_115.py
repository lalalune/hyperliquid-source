"""Fees: DayRates pretty JSON writer 0x5497eb0 (issue 3913, RE-004-node115-fees-day-rates)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fees-day-rates"
REL = HERE.relative_to(ROOT).as_posix()


def load_census():
    spec = importlib.util.spec_from_file_location("fees_day_rates_census", HERE / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import unfilled  # noqa: E402


class FeesDayRatesTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "census.py"), "--replay"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("746 raw bytes equal, 21 fields bound, 821 low-bit changes rejected", proc.stdout)

    def test_registry_entry(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-fees.json").read_text(encoding='utf-8'))
        hits = [unfilled(w) for w in shard["windows"] if w["start"] == 0x5497eb0]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual(w["id"], "node115-fees-day-rates-5497eb0")
        self.assertEqual((w["end"], w["component"], w.get("dependency")), (0x54981e5, "fees", None))
        self.assertNotIn("comparison_mode", w)
        body = (HERE / "bodies.bin").read_bytes()
        self.assertEqual(w["source"], dict(path=REL + "/bodies.bin", encoding="binary", offset=0,
                                             length=821, body_sha256=hashlib.sha256(body).hexdigest()))
        self.assertEqual(w["relocations"], dict(path=REL + "/census.json", pointer=["record", "relocations"]))
        pins = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))["evidence_sha256"]
        for name in ("bodies.bin", "census.json"):
            self.assertEqual(pins[REL + "/" + name], hashlib.sha256((HERE / name).read_bytes()).hexdigest())

    def test_changed_fields_are_rejected(self):
        census = load_census()
        image = (ROOT / census.target.BINARY).read_bytes()
        tools = census.pretty.image_tools(image)
        dst = census.target.Image(image).read(census.VA, census.SIZE)
        rec = json.loads((HERE / "census.json").read_text(encoding='utf-8'))["record"]
        body = (HERE / "bodies.bin").read_bytes()
        keep = ("offset", "width", "kind", "addend", "label", "line_col_hex", "data_hex")
        fields = [dict((k, f[k]) for k in keep if k in f) for f in rec["relocations"]]
        census.validate(tools, body, dst, fields)
        for i, f in enumerate(fields):
            bad = copy.deepcopy(fields)
            if f["label"] == "key":
                bad[i]["data_hex"] = "78"
            elif f["label"] == "location":
                bad[i]["line_col_hex"] = "00000000" + f["line_col_hex"][8:]
            elif f["label"] == "data":
                bad[i]["data_hex"] = "00" + f["data_hex"][2:]
            else:
                bad[i]["label"] = "serialize_key" if f["label"] != "serialize_key" else "collect_str"
                if f["kind"] == census.GOTPCREL:
                    bad[i]["label"] = "memcpy" if f["label"] != "memcpy" else "panicking5panic"
            with self.assertRaises((ValueError, KeyError)):
                census.validate(tools, body, dst, bad)
        flipped = bytearray(body)
        flipped[0] ^= 1
        with self.assertRaises(ValueError):
            census.validate(tools, bytes(flipped), dst, fields)


if __name__ == "__main__":
    unittest.main()
