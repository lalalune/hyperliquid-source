"""Offline tests & corruption controls for RE-012 evm built-gate closure (node #115)."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-node115-evm-built-closure"


def _load_verifier():
    spec = importlib.util.spec_from_file_location("evm_built_verify", PKT / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class EvmBuiltClosureTests(unittest.TestCase):
    def test_verify_passes_on_live_repo(self) -> None:
        mod = _load_verifier()
        res = mod.verify(ROOT, PKT)
        self.assertGreaterEqual(res["crates_passed"], 15)
        self.assertEqual(res["crates_passed"], res["crates_total"])
        self.assertEqual(res["registry_deps"], 0)
        self.assertGreater(res["evm_tests_passed"], 0)
        self.assertGreater(res["hl_node_tests_passed"], 0)

    def test_corrupted_registry_deps_rejected(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory() as td:
            tmp_pkt = pathlib.Path(td) / "pkt"
            shutil.copytree(PKT, tmp_pkt)
            s = json.loads((tmp_pkt / "summary.json").read_text())
            s["registry_deps"] = 1
            (tmp_pkt / "summary.json").write_text(json.dumps(s, sort_keys=True))
            with self.assertRaises(ValueError):
                mod.verify(ROOT, tmp_pkt)

    def test_missing_crate_run_rejected(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory() as td:
            tmp_pkt = pathlib.Path(td) / "pkt"
            shutil.copytree(PKT, tmp_pkt)
            s = json.loads((tmp_pkt / "summary.json").read_text())
            s["runs"] = [r for r in s["runs"] if r["path"] != "src/evm"]
            (tmp_pkt / "summary.json").write_text(json.dumps(s, sort_keys=True))
            with self.assertRaises(ValueError):
                mod.verify(ROOT, tmp_pkt)

    def test_tampered_log_summary_rejected(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory() as td:
            tmp_pkt = pathlib.Path(td) / "pkt"
            shutil.copytree(PKT, tmp_pkt)
            log_p = tmp_pkt / "offline-linux-check.log"
            log_p.write_text(log_p.read_text().replace("registry_deps=0", "registry_deps=1"))
            with self.assertRaises(ValueError):
                mod.verify(ROOT, tmp_pkt)


if __name__ == "__main__":
    unittest.main()
