import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw, va=0x1000):
    data = bytes(raw) + bytes(32)
    return x86_115.decode(lambda a, n: data[:n], va)


class SegmentPrefixTests(unittest.TestCase):
    def test_all_segment_prefixes_decode_register_form(self):
        # ES/CS/SS/DS/FS/GS overrides are valid legacy prefixes; the
        # decoder skipped only CS (2E), refusing the rest as opcodes.
        for seg in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
            ins = dec([seg, 0x48, 0x89, 0xD8])  # mov rax, rbx
            self.assertEqual((ins.op, ins.size), ("mov", 4), hex(seg))

    def test_ignored_segment_memory_form_decodes(self):
        # ES/CS/SS/DS overrides are ignored in 64-bit mode.
        for seg in (0x26, 0x2E, 0x36, 0x3E):
            ins = dec([seg, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0])
            self.assertEqual(ins.op, "mov", hex(seg))

    def test_fs_gs_memory_form_refuses_unmodeled_base(self):
        # FS/GS bases are real (TLS); silently dropping the prefix
        # would read the wrong address, so refuse explicitly.
        for seg in (0x64, 0x65):
            with self.assertRaises(x86_115.EvidenceError, msg=hex(seg)) as ctx:
                dec([seg, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0])
            self.assertIn("segment base", str(ctx.exception), hex(seg))

    def test_segment_before_rex_and_branch_hint(self):
        self.assertEqual(dec([0x3E, 0x74, 0x00]).op, "jcc")  # DS hint
        ins = dec([0x64, 0x48, 0x89, 0xD8])
        self.assertEqual(ins.width, 8)


if __name__ == "__main__":
    unittest.main()
