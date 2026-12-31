import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hash_signature_record_115 as mod
cpu = mod.cpu
def run(code):
    data = bytes.fromhex(code) + b"\x90" * 24
    img = types.SimpleNamespace(data=data,
                                fetch=lambda va: cpu.decode(data, 0, va),
                                read_only=lambda a: None)
    m = mod.Machine.__new__(mod.Machine)
    m.image = img; m.regs = [0x2000] * 16; m.known = [cpu.U64] * 16
    m.mem = {}; m.xmm = [bytes(range(16))] * 16; m.flags = [None] * 5
    m.pc = 0x1000; m.seen = set(); m.steps = 0; m.notes = 0
    m.case = {}; m.roles = {}; m.log = []; m.by_target = {}
    for i in range(16):
        m.mem[0x2000 + i] = 0x80 | i
    m.step()
    return m
class T(unittest.TestCase):
    def test_lock_address_size_and_length_refused(self):
        for code in ["f0660f74c1", "f0660fdbc1", "f0660fd7c1",
                     "67660f7400", "67660fdb00", "2e" * 12 + "660f74c1"]:
            with self.assertRaises(Exception, msg=code):
                run(code)
    def test_plain_forms_unchanged(self):
        self.assertEqual(run("660f74c1").xmm[0], b"\xff" * 16)
        self.assertEqual(run("2e660f74c1").xmm[0], b"\xff" * 16)
        self.assertEqual(run("660fd7c1").regs[0], 0)
if __name__ == "__main__":
    unittest.main()
