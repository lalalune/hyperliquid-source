"""RE-010 #3924. Router-2 spec clone handler 0x58c39e0: placed rebuild equals the target."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-spec-clone-58c39e0"
SPEC = importlib.util.spec_from_file_location("spec_clone_115", HERE / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class SpecClone(unittest.TestCase):
    def test_records_reproduce(self):
        verify.main([])

    def test_committed_copy(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(record["copies"]), 1)
        code = bytes.fromhex((HERE / "58c39e0.hex").read_text(encoding='utf-8'))
        self.assertEqual(code, verify.target(0x58c39e0))
        self.assertEqual(len(code), 234)
        self.assertEqual(record["main_rs_sha256"], verify.d.digest((HERE / "main.rs").read_bytes()))
        self.assertEqual(record["copies"][0]["location"]["line"], 306)

    def test_only_the_shared_promotion_number_may_change(self):
        raw = (HERE / "records.json").read_bytes()
        self.assertEqual(verify.d.digest(raw), "c0757d8723ab9facdd31a0b9c5224926af565be5e70850c3b45eedebc3e4999e")
        original = json.loads(raw)
        expected = verify.comparison_text(original)
        current = deepcopy(original)
        rel = current["rebuilt"]["relocations"]
        for i in (0, 2):
            rel[i]["symbol"] = rel[i]["symbol"].rsplit(".llvm.", 1)[0] + ".llvm.428659519179127049"
        self.assertEqual(verify.comparison_text(current), expected)
        self.assertNotEqual(original, current)
        self.assertEqual(original, json.loads(raw))

        for i, field, value in (
            (0, "symbol", rel[0]["symbol"].replace("ee69d160", "ee69d161")),
            (2, "symbol", rel[2]["symbol"].replace(".7.", ".8.")),
            (1, "symbol", rel[1]["symbol"].replace("ac3353bc", "ac3353bd")),
            (3, "symbol", rel[3]["symbol"] + ".llvm.1"),
            (0, "offset", 56), (2, "kind", 4), (2, "addend", -3),
        ):
            changed = deepcopy(current)
            changed["rebuilt"]["relocations"][i][field] = value
            with self.subTest(i=i, field=field):
                self.assertNotEqual(verify.comparison_text(changed), expected)

        for suffix in ("", ".llvm.invalid", ".llvm.123"):
            changed = deepcopy(current)
            location = changed["rebuilt"]["relocations"][2]
            location["symbol"] = location["symbol"].rsplit(".llvm.", 1)[0] + suffix
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                verify.comparison_text(changed)

    def test_wrong_destination_fails(self):
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        rel = record["rebuilt"]["relocations"]
        code = bytes.fromhex((HERE / "58c39e0.hex").read_text(encoding='utf-8'))
        blank = bytearray(code)
        for r in rel:
            blank[r["offset"]:r["offset"] + 4] = bytes(4)
        dest = {k: int(v, 16) for k, v in record["copies"][0]["destinations"].items()}
        self.assertEqual(verify.place(bytes(blank), rel, 0x58c39e0, dest), code)
        for name in dest:
            bad = dict(dest)
            bad[name] += 8
            self.assertNotEqual(verify.place(bytes(blank), rel, 0x58c39e0, bad), code)


if __name__ == "__main__":
    unittest.main()
