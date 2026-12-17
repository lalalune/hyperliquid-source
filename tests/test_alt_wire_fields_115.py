"""Static #115 record selector, caller, and ordering controls."""
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-011-alt-wire-fields/replay.py"))


class WireFields(unittest.TestCase):
    def test_exact_fdes_and_callers(self):
        report = M["replay"](False)
        self.assertEqual(report["stats"], {
            "evm_windows": 25, "evm_bytes": 8754, "staking_windows": 3, "staking_bytes": 804,
            "upgraded": 8, "upgraded_bytes": 8689, "gain": 271, "switch": 21, "simd": 60,
        })
        owners = [r["callers"] for r in report["records"] if r["callers"]]
        self.assertEqual(len(owners), 28)
        self.assertEqual(sum(len(chain) == 2 for chain in owners), 3)
        for chain in owners:
            self.assertTrue(all(c["calls"] for c in chain))
            if len(chain) == 2:
                self.assertEqual(chain[1]["description"], "struct HyperEvm with 15 elements")

    def test_wrong_gas_alias_fails_even_with_relocation_mask(self):
        source = M["WIRE"].read_text()
        self.assertEqual(source.count('b"gasLimit"'), 2)
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
            trial = Path(build) / "lib.rs"
            trial.write_text(source.replace('b"gasLimit"', 'b"gasLimiT"'))
            obj = M["compile_object"](trial, "node115_alt_chain_fields")
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        for module, name, _, starts in M["PLAN"]:
            if name not in ("TxLegacyWire", "TxEip2930Wire"):
                continue
            fn = obj.function(module, "select")
            for start in starts:
                _, end = target.fde_extent(start)
                self.assertEqual(len(fn["body"]), end-start)
                result = M["compare"](fn["body"], target.read(start, end-start), fn["relocations"])
                self.assertFalse(result["relocation_qualified"])
