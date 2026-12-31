import hashlib
import importlib.util
import json
import subprocess
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3922-evm-rpc-function-inventory"
TARGET = ROOT / "artifacts/node/115/hl-node"


class EvmRpcFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-function-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'checks.py', 'closure-bodies.tsv', 'inventory.py', 'inventory.tsv', 'offline.log', 'summary.json', 'typed-callees.tsv', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_progress_denominator_matches_inventory(self) -> None:
        total = json.loads((PKT / "summary.json").read_text())["total_function_windows"]
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["evm-rpc"]
        self.assertEqual(row["total_function_windows"], total["functions"])
        self.assertFalse(row["gates"]["identity"])

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        out = json.loads(proc.stdout)
        self.assertEqual(out["failure_count"], 0)
        self.assertTrue(out["negative_controls"]["fixed_location_relabel_rejected"])
        self.assertTrue(all(out["negative_controls"].values()))

    def test_verify_accepts_own_location_travelling_row(self) -> None:
        # inventory.py emits B/own-location-travelling when every first-party
        # Location is evm-rpc but all of them travel; verify.py must accept
        # that rule (as the RE-011 evm sibling packet does) and still reject
        # a travelling row whose Locations name another component.
        stub = types.ModuleType("inventory")
        stub.ME = "evm-rpc"
        stub.LOWER = set()
        stub.SYSROOT = ("/rustc/",)
        stub.ROOT = ROOT
        stub.F_and_callers = lambda: None
        stub.closures = lambda: []
        stub.chain_ok = lambda *a: False
        stub.typed_callees = lambda: {}
        stub.registry = lambda: {}
        saved = sys.modules.get("inventory")
        sys.modules["inventory"] = stub
        try:
            spec = importlib.util.spec_from_file_location("evm_rpc_inventory_verify", PKT / "verify.py")
            verify = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verify)
        finally:
            if saved is None:
                del sys.modules["inventory"]
            else:
                sys.modules["inventory"] = saved
        loc = ("evm_rpc/src/lib.rs", 1, 1)
        other = ("l1/src/lib.rs", 1, 1)
        fake = types.SimpleNamespace(
            by={0x1000: (0x1000, 0x1010), 0x2000: (0x2000, 0x2010)},
            locations={0x1000: [loc], 0x2000: [loc, other]},
            component={loc[0]: "evm-rpc", other[0]: "exchange"},
            travels={loc, other},
        )
        row = lambda va: {"start_va": hex(va), "end_va": hex(va + 0x10),
                          "set": "B", "rule": "own-location-travelling", "note": ""}
        self.assertEqual(verify.check([row(0x1000)], fake, {}), [])
        self.assertTrue(verify.check([row(0x2000)], fake, {}))


if __name__ == "__main__":
    unittest.main()
