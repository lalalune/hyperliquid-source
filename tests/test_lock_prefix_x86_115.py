import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class LockPrefixTests(unittest.TestCase):
    def test_lock_on_non_lockable_refused(self):
        for raw in (
            [0xF0, 0x89, 0xD8],        # lock mov eax, ebx
            [0xF0, 0x89, 0x03],        # lock mov [rbx], eax (mov not lockable)
            [0xF0, 0x01, 0xD8],        # lock add eax, ebx (register)
            [0xF0, 0xFF, 0xC0],        # lock inc eax (register)
            [0xF0, 0x39, 0x03],        # lock cmp [rbx], eax
            [0xF0, 0x85, 0x03],        # lock test [rbx], eax
            [0xF0, 0x90],              # lock nop
            [0xF0, 0x0F, 0xB1, 0xD8],  # lock cmpxchg eax, ebx (register)
        ):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                x86_115.decode(window(raw), 0)

    def test_lock_on_memory_rmw_still_decodes(self):
        cases = (
            ([0xF0, 0x01, 0x03], "add"),      # lock add [rbx], eax
            ([0xF0, 0x83, 0x03, 0x01], "add"),  # lock add dword [rbx], 1
            ([0xF0, 0xFF, 0x03], "inc"),      # lock inc dword [rbx]
            ([0xF0, 0xF7, 0x1B], "neg"),      # lock neg dword [rbx]
            ([0xF0, 0x0F, 0xB1, 0x03], "cmpxchg"),
            ([0xF0, 0x0F, 0xC1, 0x03], "xadd"),
            ([0xF0, 0x87, 0x03], "xchg"),
            ([0xF0, 0x0F, 0xAB, 0x03], "btsr"),  # lock bts [rbx], eax
        )
        for raw, op in cases:
            self.assertEqual(x86_115.decode(window(raw), 0).op, op, raw)

    def test_plain_controls_unchanged(self):
        self.assertEqual(x86_115.decode(window([0x89, 0xD8]), 0).op, "mov")
        self.assertEqual(x86_115.decode(window([0x01, 0xD8]), 0).op, "add")


if __name__ == "__main__":
    unittest.main()
