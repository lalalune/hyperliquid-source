import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as m

class FakeImage:
    def __init__(self, code):
        self.data = code + b"\x90" * 16
        self.slots = {}
        self.note_target = None
        self.panic_targets = set()
    def fetch(self, va):
        return m.decode(self.data, va - 0x1000, va)
    def read_only(self, va):
        return None

def run(code, rsp, mem=None):
    mach = m.Machine(FakeImage(code))
    mach.pc = 0x1000
    mach.set_reg(m.RSP, rsp)
    mach.set_reg(m.RBX, 0)
    for addr, val in (mem or {}).items():
        mach.store(addr, 8, val)
    mach.step()
    return mach

class T(unittest.TestCase):
    def test_push_rsp_pushes_original_rsp(self):
        # 54 is PUSH RSP: the value pushed is RSP before the decrement.
        mach = run(b"\x54", 0x8000)
        self.assertEqual(mach.get(m.RSP, 64), 0x7FF8)
        self.assertEqual(mach.load(0x7FF8, 8), 0x8000)
    def test_pop_rsp_keeps_popped_value(self):
        # 5C is POP RSP: RSP becomes the popped value, not old RSP + 8.
        mach = run(b"\x5c", 0x8000, {0x8000: 0x9000})
        self.assertEqual(mach.get(m.RSP, 64), 0x9000)
    def test_push_pop_other_register_unchanged(self):
        mach = run(b"\x53", 0x8000)  # push rbx (0)
        self.assertEqual((mach.get(m.RSP, 64), mach.load(0x7FF8, 8)), (0x7FF8, 0))
        mach = run(b"\x5b", 0x8000, {0x8000: 0x1234})  # pop rbx
        self.assertEqual((mach.get(m.RSP, 64), mach.get(m.RBX, 64)), (0x8008, 0x1234))
    def test_pop_sp_word_preserves_incremented_upper(self):
        # 66 5C is POP SP: low word from stack, upper bits of RSP+2 kept.
        mach = run(b"\x66\x5c", 0x1122334455668000, {0x1122334455668000: 0xABCD})
        self.assertEqual(mach.get(m.RSP, 64), 0x112233445566ABCD)

if __name__ == "__main__":
    unittest.main()
