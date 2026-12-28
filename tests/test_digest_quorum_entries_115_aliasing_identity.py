import importlib.util, os, pathlib, unittest
TOOL = "digest_quorum_entries_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_art = types.ModuleType("artifacts"); _art.ROOT = pathlib.Path("/tmp")
_art.check = lambda binary, identity: None
_art.manifest_item = lambda root, rel: {"sha256": "x"}
_fde = types.ModuleType("fde_extents"); _fde.fde_extents = lambda data: (None, [], None)
_frz = types.ModuleType("freeze_snapshot_115")
_frz.SHA256 = "x"; _frz.RELATIVE = "bin"; _frz.fixed = lambda data, va, expect: None
_frz.read_va = lambda data, va, n: b""
_frz.render = lambda result: b"{}\n"
_calls = {0x54897e0:[0x5a055b0], 0x5486720:[0x5a06db6],
          0x5afa1f0:[0x5488dd2,0x548bf13], 0x5afa030:[0x5488e0c,0x548bf4b],
          0x5626ce0:[0x5444c62,0x5489611,0x548c70d,0x55f3309,0x5621809,0x5636898],
          0x54cae80:[0x539200b,0x5392018,0x5392025,0x5392032,0x54cf27f],
          0x5afa5d0:[0x54ca888,0x54cb058]}
_frz.direct_calls = lambda data, target: list(_calls[target])
_owners = {0x5a055b0:0x5a04e40, 0x5a06db6:0x5a06600, 0x548bf13:0x54897e0,
           0x5488dd2:0x5486720, 0x539200b:0x538cd30, 0x54cb058:0x54cae80,
           0x54ca888:0x54ca6b0, 0x5afa6eb:0x5afa5d0, 0x4e35128:0x4e34ce0,
           0x54815ff:0x5480950}
_frz.frame = lambda fdes, site: _owners[site]
sys.modules.update({"artifacts": _art, "fde_extents": _fde,
                    "freeze_snapshot_115": _frz})
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import tempfile
class T(unittest.TestCase):
    def test_defect_evidence_symlink_aliases_binary(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td); binary = td / "bin"; binary.write_bytes(b"BINARY")
            out = td / "out"; out.mkdir(); (out / "evidence.json").symlink_to(binary)
            with self.assertRaises(ValueError):
                m.generate(binary=binary, output=out)
            self.assertEqual(binary.read_bytes(), b"BINARY")
    def test_control(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td); binary = td / "bin"; binary.write_bytes(b"BINARY")
            out = td / "out"
            m.generate(binary=binary, output=out)
            self.assertEqual((out / "evidence.json").read_bytes(), b"{}\n")
            self.assertEqual(binary.read_bytes(), b"BINARY")
if __name__ == "__main__": unittest.main()
