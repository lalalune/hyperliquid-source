import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import dex_registry_container_writers_115 as container
import fees_credit_distribution_115 as fees

class FakeImage:
    """For the container-writers decoder: code at va 0."""
    def __init__(self, code):
        self.code = bytes(code) + bytes(16)
        self.cache = {}
        self.reloc = {}
    def read(self, va, n):
        return self.code[va:va + n]

class FeesImage:
    """For the fees decoder: code at va 0x1000."""
    BASE = 0x1000
    def __init__(self, code):
        self.code = bytes(code)
    def read(self, va, n):
        return self.code[va - self.BASE:va - self.BASE + n]

def run_container(code, rax, rdx, rcx):
    m = container.Machine(FakeImage(code), set(), {}, {}, set())
    m.regs[0], m.regs[2], m.regs[1] = rax, rdx, rcx
    m.run(0)
    return m.regs[0], m.regs[2], m.cf, m.of

def run_fees(code, rax, rdx, rcx):
    img = FeesImage(code)
    insns = fees.decode_range(img, FeesImage.BASE, FeesImage.BASE + len(code))
    m = fees.Machine(img, insns)
    m.regs[0], m.regs[2], m.regs[1] = rax, rdx, rcx
    m.run(FeesImage.BASE)
    return m.regs[0], m.regs[2], m.cf, m.of

class MulOperandSize(unittest.TestCase):
    def check_both(self, code, rax, rdx, rcx, want):
        for name, run in (("container", run_container), ("fees", run_fees)):
            self.assertEqual(run(code, rax, rdx, rcx), want, name)

    def test_mul_r32(self):
        # f7 e1 c3 = mul ecx; ret. EAX=0xffffffff * ECX=2 -> EDX:EAX = 1:0xfffffffe,
        # upper halves of RAX/RDX zeroed; garbage above bit 31 must not participate.
        self.check_both([0xf7, 0xe1, 0xc3],
                        0xdeadbeef_ffffffff, 0x11111111_22222222, 0x33333333_00000002,
                        (0xfffffffe, 1, True, True))
        # small product: CF=OF=0, RDX zeroed
        self.check_both([0xf7, 0xe1, 0xc3],
                        0xdeadbeef_00000003, 0x11111111_22222222, 0x33333333_00000004,
                        (12, 0, False, False))

    def test_mul_r16(self):
        # 66 f7 e1 c3 = mul cx; ret. AX=0xffff * CX=2 -> DX:AX = 1:0xfffe,
        # upper 48 bits of RAX/RDX preserved.
        self.check_both([0x66, 0xf7, 0xe1, 0xc3],
                        0xaaaa_bbbb_cccc_ffff, 0x1111_2222_3333_4444, 0x5555_6666_7777_0002,
                        (0xaaaa_bbbb_cccc_fffe, 0x1111_2222_3333_0001, True, True))

    def test_mul_r64_unchanged(self):
        # 48 f7 e1 c3 = mul rcx; ret. RAX=2**63 * RCX=2 -> RDX:RAX = 1:0.
        self.check_both([0x48, 0xf7, 0xe1, 0xc3],
                        1 << 63, 0x1111, 2,
                        (0, 1, True, True))

if __name__ == "__main__":
    unittest.main()
