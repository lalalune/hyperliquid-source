"""RE-010 #3924. Router-2 user class gate handler 0x52562e0: placed rebuild equals the target."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-class-gate-52562e0"
SPEC = importlib.util.spec_from_file_location("class_gate_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class ClassGate(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copy(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 1)
        code = bytes.fromhex((HERE / "52562e0.hex").read_text(encoding='utf-8'))
        self.assertEqual(code, verify.target(0x52562e0))
        self.assertEqual(len(code), 248)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))
        self.assertEqual(record["copies"][0]["location"]["line"], 219)

    def test_wrong_destination_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        code = bytes.fromhex((HERE / "52562e0.hex").read_text(encoding='utf-8'))
        blank = bytearray(code)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        dest = {k: int(v, 16) for k, v in record["copies"][0]["destinations"].items()}
        self.assertEqual(verify.place(bytes(blank), rel, 0x52562e0, dest), code)
        for name in dest:
            bad = dict(dest)
            bad[name] += 8
            self.assertNotEqual(verify.place(bytes(blank), rel, 0x52562e0, bad), code)


if __name__ == "__main__":
    unittest.main()
