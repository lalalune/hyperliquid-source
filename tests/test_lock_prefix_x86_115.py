import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as cpu

def dec(code):
    raw = bytes(code) + bytes(16)
    return cpu.decode(lambda va, n: raw[va:va + n], 0)

class LockPrefixTests(unittest.TestCase):
    def test_lock_register_dest_refused(self):
        # f0 89 c8 lock mov eax, ecx / f0 01 c8 lock add eax, ecx: #UD
        for code in ([0xf0,0x89,0xc8], [0xf0,0x01,0xc8]):
            with self.assertRaises(cpu.EvidenceError):
                dec(code)
    def test_lock_load_direction_refused(self):
        # f0 03 01 lock add eax, [rcx] / f0 8b 01 lock mov eax, [rcx]: #UD
        for code in ([0xf0,0x03,0x01], [0xf0,0x8b,0x01]):
            with self.assertRaises(cpu.EvidenceError):
                dec(code)
    def test_lock_non_rmw_refused(self):
        # f0 90 lock nop / f0 c3 lock ret / f0 39 01 lock cmp [rcx], eax
        # f0 85 01 lock test [rcx], eax / f0 0f a3 01 lock bt [rcx], eax: #UD
        for code in ([0xf0,0x90], [0xf0,0xc3], [0xf0,0x39,0x01],
                     [0xf0,0x85,0x01], [0xf0,0x0f,0xa3,0x01]):
            with self.assertRaises(cpu.EvidenceError):
                dec(code)
    def test_lock_memory_rmw_controls(self):
        # lock add/cmpxchg/inc/xchg/neg/bts on [rcx] stay decodable
        cases = [([0xf0,0x01,0x01], "add"), ([0xf0,0x0f,0xb1,0x01], "cmpxchg"),
                 ([0xf0,0xff,0x01], "inc"), ([0xf0,0x87,0x01], "xchg"),
                 ([0xf0,0xf7,0x19], "neg"), ([0xf0,0x0f,0xab,0x01], "btsr")]
        for code, op in cases:
            self.assertEqual(dec(code).op, op)
    def test_plain_controls(self):
        self.assertEqual(dec([0x89,0xc8]).op, "mov")
        self.assertEqual(dec([0x01,0x01]).op, "add")
        self.assertEqual(dec([0x90]).op, "nop")

if __name__ == "__main__":
    unittest.main()
