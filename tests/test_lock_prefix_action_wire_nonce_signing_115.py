import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402

TOOLS = (action_wire_nonce_admission_115, action_wire_signing_digest_115)


def decode(tool, code):
    return tool.decode(lambda va, n: code.ljust(16, b"\x90"), 0x1000)


class LockPrefixTests(unittest.TestCase):
    def test_lock_on_non_lockable_refused(self):
        # LOCK is #UD outside the read-modify-write list (Intel SDM):
        # mov, cmp/test, plain bt, push, nop, branches, SSE moves.
        refused = (
            b"\xf0\x89\xd8",              # lock mov eax, ebx
            b"\xf0\x89\x18",              # lock mov [rax], ebx
            b"\xf0\x39\xd8",              # lock cmp eax, ebx
            b"\xf0\x85\xd8",              # lock test eax, ebx
            b"\xf0\x0f\xa3\xd8",          # lock bt eax, ebx
            b"\xf0\x0f\xa3\x18",          # lock bt [rax], ebx
            b"\xf0\x0f\xba\x20\x03",      # lock bt [rax], 3
            b"\xf0\x50",                  # lock push rax
            b"\xf0\x90",                  # lock nop
            b"\xf0\xc3",                  # lock ret
            b"\xf0\x0f\x28\xc1",          # lock movaps xmm0, xmm1
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_lock_register_destination_refused(self):
        # Even lockable mnemonics raise #UD with a register destination.
        refused = (
            b"\xf0\x01\xd8",              # lock add eax, ebx
            b"\xf0\x03\x18",              # lock add ebx, [rax]
            b"\xf0\x83\xc0\x01",          # lock add eax, 1
            b"\xf0\x87\xd8",              # lock xchg eax, ebx
            b"\xf0\x0f\xb1\xd8",          # lock cmpxchg eax, ebx
            b"\xf0\x0f\xc1\xd8",          # lock xadd eax, ebx
            b"\xf0\xff\xc0",              # lock inc eax
            b"\xf0\xf7\xd0",              # lock not eax
            b"\xf0\x0f\xab\xd8",          # lock bts eax, ebx
            b"\xf0\x0f\xba\xe8\x03",      # lock bts eax, 3
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code in refused:
                    with self.assertRaises(tool.EvidenceError):
                        decode(tool, code)

    def test_lock_memory_destination_decodes(self):
        # The defined forms keep decoding exactly as before.
        allowed = (
            (b"\xf0\x01\x18", "add"),     # lock add [rax], ebx
            (b"\xf0\x83\x00\x01", "add"),  # lock add [rax], 1
            (b"\xf0\x87\x18", "xchg"),    # lock xchg [rax], ebx
            (b"\xf0\x0f\xb1\x18", "cmpxchg"),
            (b"\xf0\x0f\xc1\x18", "xadd"),
            (b"\xf0\xff\x00", "inc"),     # lock inc dword [rax]
            (b"\xf0\xf7\x10", "not"),     # lock not dword [rax]
            (b"\xf0\xf7\x18", "neg"),     # lock neg dword [rax]
            (b"\xf0\x0f\xab\x18", "btsr"),  # lock bts [rax], ebx
            (b"\xf0\x0f\xba\x28\x03", "btsi"),  # lock bts [rax], 3
            (b"\xf0\x0f\xba\x30\x03", "btri"),  # lock btr [rax], 3
            (b"\xf0\x0f\xba\x38\x03", "btci"),  # lock btc [rax], 3
            (b"\x01\xd8", "add"),         # unlocked add eax, ebx
            (b"\x89\xd8", "mov"),         # unlocked mov eax, ebx
        )
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for code, op in allowed:
                    self.assertEqual(decode(tool, code).op, op)


if __name__ == "__main__":
    unittest.main()
