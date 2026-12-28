import importlib.util, os, pathlib, sys, types, unittest
TOOL = "abci_digest_check_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
for _n in ("artifacts","fde_extents","freeze_snapshot_115","decimal_scaled_u64"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
_a=sys.modules["artifacts"]; _a.ROOT=pathlib.Path("/tmp"); _a.check=lambda *x,**k: None; _a.manifest_item=lambda *x,**k: {}
sys.modules["fde_extents"].fde_extents=lambda *x,**k: (None,[],None)
_f=sys.modules["freeze_snapshot_115"]
for _k,_v in dict(RELATIVE="artifacts/node/115/hl-node",SHA256="x",TARGET=pathlib.Path("/tmp/x"),direct_calls=lambda *x,**k: [],fixed=lambda *x,**k: None,frame=lambda *x,**k: 0,read_va=lambda *x,**k: b"",relative_relocations=lambda *x,**k: {},rip_target=lambda *x,**k: 0,text=lambda *x,**k: (0,b"")).items(): setattr(_f,_k,_v)
_d=sys.modules["decimal_scaled_u64"]; _d.INPUT=0x100000; _d.STACK=0x200000; _d.U64=(1<<64)-1; _d.RBX=3; _d.R14=14; _d.R15=15; _d.RSP=4; _d.RBP=5; _d.Machine=object; _d.Image=object
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def stub_bind():
    m.fixed = lambda *a: None
    m.rip_target = lambda data, va, prefix, length: dict(
        (r[0], r[3]) for r in m.REFERENCES)[va]
    m.read_va = lambda data, va, n: m.STRINGS[va]
    m.relative_relocations = lambda data: {m.RECORD_SLOT: m.RECORD}
    code = bytearray(0x1820 + len(m.COMPARE))
    code[0:len(m.COMPARE)] = m.COMPARE
    code[0x1820:0x1820 + len(m.COMPARE)] = m.COMPARE
    m.text = lambda data: (0x5a05d07, bytes(code))
    m.lea_refs = lambda data, target: [0x2d2511b, 0x5a061ff, 0x5a07a54]
    frames = {0x5a05d07: m.WRAPPER_A, 0x5a07527: m.WRAPPER_B,
              0x2d2511b: 0x2d23610, 0x5a061ff: m.WRAPPER_A,
              0x5a07a54: m.WRAPPER_B}
    m.frame = lambda fdes, v: frames[v]
    m.direct_calls = lambda data, target: [0x5a07fe5, 0x5a08845]
class T(unittest.TestCase):
    def test_defect_cleared_fixed_table_skips_checks(self):
        stub_bind(); saved = dict(m.FIXED)
        try:
            m.FIXED.clear()
            with self.assertRaisesRegex(ValueError, "pinned"):
                m.bind(b"x", [])
        finally:
            m.FIXED.update(saved)
    def test_control(self):
        stub_bind()
        result = m.bind(b"x", [])
        self.assertEqual(result["component"], "abci")
        self.assertEqual(result["compare"]["wrappers"],
                         [hex(m.WRAPPER_A), hex(m.WRAPPER_B)])
if __name__ == "__main__": unittest.main()
