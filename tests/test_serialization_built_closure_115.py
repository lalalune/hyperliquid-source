"""Offline tests & corruption controls for RE-005 serialization built-gate closure (node #115)."""
from __future__ import annotations
import importlib.util, json, pathlib, shutil, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-005-node115-serialization-built-closure"

def _load_verifier():
    spec = importlib.util.spec_from_file_location("ser_built_verify", PKT / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod

class SerializationBuiltClosureTests(unittest.TestCase):
    def test_verify_passes_on_live_repo(self) -> None:
        mod = _load_verifier()
        res = mod.verify(ROOT, PKT)
        self.assertGreaterEqual(res["crates_passed"], 29)
        self.assertEqual(res["crates_passed"], res["crates_total"])
        self.assertEqual(res["registry_deps"], 0)
        self.assertEqual(res["bincode_fork_stub_hits"], 0)
        self.assertTrue(res["hl_node_linked"])

    def test_corrupted_summary_rejected(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory() as td:
            tmp_pkt = pathlib.Path(td) / "pkt"
            shutil.copytree(PKT, tmp_pkt)
            s = json.loads((tmp_pkt / "summary.json").read_text())
            s["registry_deps"] = 1
            (tmp_pkt / "summary.json").write_text(json.dumps(s, sort_keys=True))
            with self.assertRaises(ValueError):
                mod.verify(ROOT, tmp_pkt)

    def test_missing_crate_rejected(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory() as td:
            tmp_pkt = pathlib.Path(td) / "pkt"
            shutil.copytree(PKT, tmp_pkt)
            s = json.loads((tmp_pkt / "summary.json").read_text())
            s["crates"].pop()
            (tmp_pkt / "summary.json").write_text(json.dumps(s, sort_keys=True))
            with self.assertRaises(ValueError):
                mod.verify(ROOT, tmp_pkt)

if __name__ == "__main__":
    unittest.main()
