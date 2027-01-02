"""Fees: DayParent pretty JSON writer 0x5499f70 (issue 3913, RE-004-node115-agy-fees-day-parent)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-agy-fees-day-parent"
REL = HERE.relative_to(ROOT).as_posix()


def load_census():
    spec = importlib.util.spec_from_file_location("agy_fees_day_parent_census", HERE / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AgyFeesDayParentTest(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "census.py"), "--replay"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("1118 raw bytes equal, 24 fields bound, 1207 low-bit changes rejected", proc.stdout)

    def test_registry_entry_and_pins(self):
        shard = json.loads((ROOT / "research/byte-windows/agy-fees-day-parent.json").read_text(encoding='utf-8'))
        hits = [w for w in shard["windows"] if w["start"] == 0x5499f70]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual(w["id"], "node115-agy-fees-day-parent-5499f70")
        self.assertEqual((w["end"], w["component"], w.get("dependency")), (0x549a427, "fees", None))
        self.assertNotIn("comparison_mode", w)
        body = (HERE / "bodies.bin").read_bytes()
        cur = w
        while cur["source"]["path"] != REL + "/bodies.bin" and "prior_candidate" in cur:
            self.assertEqual((cur["start"], cur["end"], cur["target_body_sha256"]), (cur["prior_candidate"]["start"], cur["prior_candidate"]["end"], cur["prior_candidate"]["target_body_sha256"]))
            cur = cur["prior_candidate"]
        self.assertEqual(
            cur["source"],
            dict(
                path=REL + "/bodies.bin",
                encoding="binary",
                offset=0,
                length=1207,
                body_sha256=hashlib.sha256(body).hexdigest(),
            ),
        )
        self.assertEqual(cur["relocations"], dict(path=REL + "/census.json", pointer=["record", "relocations"]))
        # Ensure stale extent-mismatch entry was removed from fp-fees.json
        fp_shard = json.loads((ROOT / "research/byte-windows/fp-fees.json").read_text(encoding='utf-8'))
        self.assertEqual([x for x in fp_shard["windows"] if x["start"] == 0x5499f70], [])
        pins = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))["evidence_sha256"]
        for name in ("bodies.bin", "census.json"):
            self.assertEqual(pins[REL + "/" + name], hashlib.sha256((HERE / name).read_bytes()).hexdigest())

    def test_changed_fields_and_bitflip_rejected(self):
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
            elif f["kind"] == census.GOTPCREL:
                bad[i]["label"] = "memcpy" if f["label"] != "memcpy" else "panicking5panic"
            else:
                bad[i]["label"] = "serialize_key" if f["label"] != "serialize_key" else "Frac_serialize"
            with self.assertRaises((ValueError, KeyError)):
                census.validate(tools, body, dst, bad)
        flipped = bytearray(body)
        flipped[0] ^= 1
        with self.assertRaises(ValueError):
            census.validate(tools, bytes(flipped), dst, fields)


if __name__ == "__main__":
    unittest.main()
