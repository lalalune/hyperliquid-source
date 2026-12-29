import importlib.util, os, pathlib, sys, types, unittest
TOOL = "visor_abci_state_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
for _n in ("artifacts","fde_extents","freeze_snapshot_115","decimal_scaled_u64","elf_index","byte_progress"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
_a=sys.modules["artifacts"]; _a.ROOT=pathlib.Path("/tmp"); _a.check=lambda *x,**k: None; _a.manifest_item=lambda *x,**k: {}
sys.modules["fde_extents"].fde_extents=lambda *x,**k: (None,[],None)
for _k in ("eh_frame_records","parse_cie","sdata4","sleb","uleb"): setattr(sys.modules["fde_extents"],_k,lambda *x,**k: None)
sys.modules["fde_extents"].INDIRECT_PCREL_SDATA4=0; sys.modules["fde_extents"].PCREL_SDATA4=0
sys.modules["elf_index"].sections=lambda *x,**k: []
sys.modules["byte_progress"].relaxation_bytes=lambda *x,**k: b""
_f=sys.modules["freeze_snapshot_115"]
for _k,_v in dict(RELATIVE="artifacts/node/115/hl-node",SHA256="x",TARGET=pathlib.Path("/tmp/x"),direct_calls=lambda *x,**k: [],fixed=lambda *x,**k: None,frame=lambda *x,**k: 0,read_va=lambda *x,**k: b"",relative_relocations=lambda *x,**k: {},rip_target=lambda *x,**k: 0,text=lambda *x,**k: (0,b"")).items(): setattr(_f,_k,_v)
_d=sys.modules["decimal_scaled_u64"]; _d.INPUT=0x100000; _d.STACK=0x200000; _d.U64=(1<<64)-1; _d.RBX=3; _d.R14=14; _d.R15=15; _d.RSP=4; _d.RBP=5; _d.Machine=object; _d.Image=object
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_defect(self):
        value = []
        for _ in range(5000):
            value = [value]
        with self.assertRaises(ValueError):
            m.render({"x": value})
    def test_control(self):
        out = m.render({"a": [1, "x", True, None]})
        self.assertIn(b'"a"', out)
if __name__ == "__main__":
    unittest.main()
