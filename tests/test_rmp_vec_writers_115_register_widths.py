import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
_core = types.ModuleType("decimal_scaled_u64")
for _i, _n in enumerate(("RAX", "RCX", "RDX", "RBX", "RSP", "RBP",
                         "RSI", "RDI", "R8", "R9", "R10", "R11",
                         "R12", "R13", "R14", "R15")):
    setattr(_core, _n, _i)
_core.Machine = object
_core.Done = type("Done", (Exception,), {})
_core.RETURN_MARK = 0
_core.STACK = 0
sys.modules.setdefault("decimal_scaled_u64", _core)
import rmp_vec_writers_115 as mod  # noqa: E402
def run(fn, arg, data=b""):
    spec = {"fn": fn, "cap": 64, "len": 0, "arg": arg, "data": data}
    env, mem = mod.build_state(spec)
    if fn == "marker":
        ret = mod.model_marker(env, mem, *arg)
    elif fn == "str":
        ret = mod.model_str(env, mem, mod.DATA, arg[0])
    else:
        mod.model_uint(env, mem, mod.OUT, arg[0]); ret = ()
    ptr, length = mod.rd(mem, mod.VEC + 8, 8), mod.rd(mem, mod.VEC + 0x10, 8)
    body = bytes(mem.get(ptr + i, 0) for i in range(length))
    return ret, body
class T(unittest.TestCase):
    def test_uint_register_width(self):
        self.assertEqual(run("uint", (-1,))[1],
                         bytes.fromhex("cfffffffffffffffff"))
        self.assertEqual(run("uint", ((1 << 64) + 5,))[1], b"\x05")
        self.assertEqual(run("uint", (200,))[1], bytes.fromhex("ccc8"))
    def test_marker_byte_width(self):
        self.assertEqual(run("marker", (0x1c0, 0)), ((0,), b"\xc0"))
        self.assertEqual(run("marker", (0xc0, 0)), ((0,), b"\xc0"))
    def test_str_length_width(self):
        ret, body = run("str", (-1,))
        self.assertEqual(ret, (1, mod.ERR))
        self.assertEqual(body, bytes.fromhex("dbffffffff"))
        ret, body = run("str", ((1 << 64) + 5,), b"hello")
        self.assertEqual(ret, (2, 0))
        self.assertEqual(body, b"\xa5hello")
if __name__ == "__main__":
    unittest.main()
